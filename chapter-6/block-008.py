"""Consent ledger Lambda: append-only, hash-chained consent events.

Environment variables (all required unless noted):
  TABLE_NAME, EVENT_BUS_NAME, EVENT_SOURCE, HMAC_SECRET_ID, ALLOWED_PURPOSES,
  PRIVACY_OPS_GROUP (optional), LOG_LEVEL (optional)
"""
import hashlib
import hmac
import json
import logging
import os
import re
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

LOG = logging.getLogger()
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

TABLE_NAME = os.environ["TABLE_NAME"]
EVENT_BUS_NAME = os.environ["EVENT_BUS_NAME"]
EVENT_SOURCE = os.environ["EVENT_SOURCE"]
HMAC_SECRET_ID = os.environ["HMAC_SECRET_ID"]
ALLOWED_PURPOSES = {p.strip() for p in os.environ["ALLOWED_PURPOSES"].split(",") if p.strip()}
OPS_GROUP = os.environ.get("PRIVACY_OPS_GROUP", "privacy-ops")

EVENT_TYPES = {"GRANTED", "WITHDRAWN", "RENEWED", "EXPIRED"}
CHANNELS = {"mobile_app", "web", "ops_assisted", "consent_manager"}
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,64}$")
LANG_RE = re.compile(r"^[a-z]{2,3}(-[A-Za-z]{2,4})?$")
MAX_RETRIES = 5

# Fields covered by the hash chain. Keep identical in verify_chain.py.
CHAIN_FIELDS = [
    "subject_ref", "seq", "purpose_id", "purpose_version", "event_type",
    "notice_version", "notice_language", "channel", "ui_surface",
    "artefact_ref", "created_at", "prev_hash",
]
GENESIS_HASH = "0" * 64

_table = boto3.resource("dynamodb").Table(TABLE_NAME)
_events = boto3.client("events")
_secrets = boto3.client("secretsmanager")
_hmac_key = None


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _json_default(obj):
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    raise TypeError(f"Unserialisable type: {type(obj)}")


def _response(status, body):
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
        "body": json.dumps(body, default=_json_default),
    }


def _get_hmac_key():
    global _hmac_key
    if _hmac_key is None:
        try:
            value = _secrets.get_secret_value(SecretId=HMAC_SECRET_ID)["SecretString"]
        except ClientError:
            LOG.exception("HMAC secret unavailable")
            raise ApiError(503, "Ledger temporarily unavailable")
        if not value or len(value) < 32:
            LOG.error("HMAC secret missing or too short; populate it before use")
            raise ApiError(503, "Ledger not initialised")
        _hmac_key = value.encode("utf-8")
    return _hmac_key


def pseudonymise(subject_id):
    return hmac.new(_get_hmac_key(), subject_id.encode("utf-8"), hashlib.sha256).hexdigest()


def compute_event_hash(item):
    core = {field: item[field] for field in CHAIN_FIELDS}
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), default=_json_default)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _claims(event):
    try:
        return event["requestContext"]["authorizer"]["jwt"]["claims"]
    except (KeyError, TypeError):
        raise ApiError(401, "Unauthenticated")


def _is_ops(claims):
    return OPS_GROUP in str(claims.get("cognito:groups", ""))


def _validate(body):
    required = ["purpose_id", "purpose_version", "event_type", "notice_version",
                "notice_language", "channel", "ui_surface"]
    missing = [f for f in required if not body.get(f)]
    if missing:
        raise ApiError(400, f"Missing fields: {', '.join(missing)}")
    if body["purpose_id"] not in ALLOWED_PURPOSES:
        raise ApiError(400, "Unknown purpose_id")
    if body["event_type"] not in EVENT_TYPES:
        raise ApiError(400, "Invalid event_type")
    if body["channel"] not in CHANNELS:
        raise ApiError(400, "Invalid channel")
    for f in ("purpose_version", "notice_version", "ui_surface"):
        if not TOKEN_RE.match(str(body[f])):
            raise ApiError(400, f"Invalid {f}")
    if not LANG_RE.match(body["notice_language"]):
        raise ApiError(400, "Invalid notice_language")
    artefact_ref = str(body.get("artefact_ref", ""))
    if artefact_ref and not TOKEN_RE.match(artefact_ref):
        raise ApiError(400, "Invalid artefact_ref")
    if body["channel"] == "consent_manager" and not artefact_ref:
        raise ApiError(400, "artefact_ref is required for consent_manager events")
    return artefact_ref


def _latest(subject_ref):
    result = _table.query(
        KeyConditionExpression=Key("subject_ref").eq(subject_ref),
        ScanIndexForward=False,
        Limit=1,
        ConsistentRead=True,
    )
    items = result.get("Items", [])
    return items[0] if items else None


def record_event(subject_id, body, request_id):
    artefact_ref = _validate(body)
    subject_ref = pseudonymise(subject_id)

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            latest = _latest(subject_ref)
        except ClientError:
            LOG.exception("Ledger read failed")
            raise ApiError(503, "Ledger temporarily unavailable")

        prev_hash = latest["event_hash"] if latest else GENESIS_HASH
        seq = int(latest["seq"]) + 1 if latest else 1

        item = {
            "subject_ref": subject_ref,
            "seq": seq,
            "purpose_id": body["purpose_id"],
            "purpose_version": str(body["purpose_version"]),
            "event_type": body["event_type"],
            "notice_version": str(body["notice_version"]),
            "notice_language": body["notice_language"],
            "channel": body["channel"],
            "ui_surface": str(body["ui_surface"]),
            "artefact_ref": artefact_ref,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
            "prev_hash": prev_hash,
            "request_id": request_id,
        }
        item["event_hash"] = compute_event_hash(item)

        try:
            _table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(subject_ref) AND attribute_not_exists(seq)",
            )
            break
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "ConditionalCheckFailedException":
                LOG.info("Sequence conflict, retrying (attempt %s)", attempt)
                continue
            LOG.exception("Ledger write failed")
            raise ApiError(503, "Ledger temporarily unavailable")
    else:
        raise ApiError(409, "Concurrent updates; please retry")

    propagation = "not_required"
    if item["event_type"] == "WITHDRAWN":
        propagation = _publish_withdrawal(subject_id, item, request_id)

    LOG.info(json.dumps({"msg": "consent_event_recorded", "purpose_id": item["purpose_id"],
                         "event_type": item["event_type"], "seq": seq, "request_id": request_id}))
    return {"seq": seq, "event_hash": item["event_hash"], "created_at": item["created_at"],
            "propagation": propagation}


def _publish_withdrawal(subject_id, item, request_id):
    detail = {
        "subject_id": subject_id,
        "purpose_id": item["purpose_id"],
        "seq": item["seq"],
        "created_at": item["created_at"],
        "request_id": request_id,
    }
    try:
        result = _events.put_events(Entries=[{
            "EventBusName": EVENT_BUS_NAME,
            "Source": EVENT_SOURCE,
            "DetailType": "ConsentWithdrawn",
            "Detail": json.dumps(detail),
        }])
        if result.get("FailedEntryCount", 0) > 0:
            raise RuntimeError("EventBridge reported failed entries")
        return "published"
    except (ClientError, RuntimeError):
        # The ledger row is already committed. Alert so operations can replay.
        LOG.error("WITHDRAWAL_PROPAGATION_FAILED %s",
                  json.dumps({"purpose_id": item["purpose_id"], "seq": item["seq"],
                              "request_id": request_id}))
        return "pending_replay"


def query_history(subject_id):
    subject_ref = pseudonymise(subject_id)
    items, kwargs = [], {
        "KeyConditionExpression": Key("subject_ref").eq(subject_ref),
        "ConsistentRead": True,
    }
    while True:
        try:
            page = _table.query(**kwargs)
        except ClientError:
            LOG.exception("Ledger query failed")
            raise ApiError(503, "Ledger temporarily unavailable")
        items.extend(page.get("Items", []))
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]

    state = {}
    for it in items:  # ascending seq, so the last event per purpose wins
        state[it["purpose_id"]] = {
            "active": it["event_type"] in {"GRANTED", "RENEWED"},
            "last_event": it["event_type"],
            "seq": it["seq"],
            "notice_version": it["notice_version"],
            "as_of": it["created_at"],
        }
    history = [{k: v for k, v in it.items() if k != "subject_ref"} for it in items]
    return {"current_state": state, "history": history}


def lambda_handler(event, context):
    request_id = getattr(context, "aws_request_id", "local")
    try:
        claims = _claims(event)
        sub, ops = claims.get("sub"), _is_ops(claims)
        if not sub:
            raise ApiError(401, "Unauthenticated")
        route = event.get("routeKey", "")

        if route == "POST /consents":
            try:
                body = json.loads(event.get("body") or "{}")
            except json.JSONDecodeError:
                raise ApiError(400, "Body must be valid JSON")
            subject_id = str(body.get("subject_id") or sub)
            if subject_id != sub and not ops:
                raise ApiError(403, "Forbidden")
            return _response(201, record_event(subject_id, body, request_id))

        if route == "GET /consents/{subject_id}":
            subject_id = (event.get("pathParameters") or {}).get("subject_id", "")
            if not subject_id:
                raise ApiError(400, "subject_id required")
            if subject_id != sub and not ops:
                raise ApiError(403, "Forbidden")
            return _response(200, query_history(subject_id))

        raise ApiError(404, "Not found")
    except ApiError as err:
        return _response(err.status, {"error": err.message, "request_id": request_id})
    except Exception:  # noqa: BLE001 - last-resort guard, never leak internals
        LOG.exception("Unhandled error")
        return _response(500, {"error": "Internal error", "request_id": request_id})
