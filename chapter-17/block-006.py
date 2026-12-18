#!/usr/bin/env python3
"""
consent_webhook.py â€” signed Consent Manager webhook: verification, receiver, worker.

Handlers (set as Lambda handlers):
  consent_webhook.receiver_handler   API Gateway proxy -> verify -> validate -> SQS FIFO
  consent_webhook.worker_handler     SQS FIFO -> idempotent state -> ledger writer -> seal -> EventBridge

Environment variables (nothing is hard-coded):
  Receiver: CM_PUBLIC_KEYS_SECRET_ID | CM_PUBLIC_KEYS_JSON, QUEUE_URL, DATA_FIDUCIARY_ID,
            MAX_CLOCK_SKEW_SECONDS (300), KEY_CACHE_SECONDS (300), MAX_BODY_BYTES (65536)
  Worker:   STATE_TABLE, LEDGER_WRITER_ARN, EVENT_BUS_NAME, SEAL_KEY_ID, DATA_FIDUCIARY_ID

Local check (no AWS needed):  python consent_webhook.py --self-test

Illustrative signing scheme (replace with the Consent Manager's real specification):
  message   = X-Timestamp + "." + raw_request_body
  signature = base64url(ECDSA-P256-SHA256 DER or raw r||s)  or  base64url(RSA PKCS#1 v1.5 SHA-256)
  headers   = X-Key-Id, X-Timestamp (unix seconds), X-Signature
"""
import base64
import hashlib
import json
import logging
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

LOG = logging.getLogger("consent_webhook")
LOG.setLevel(logging.INFO)

EVENT_TYPES = {"CONSENT_GRANTED", "CONSENT_MODIFIED", "CONSENT_WITHDRAWN", "CONSENT_EXPIRED", "CONSENT_DENIED"}
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PII_LIKE = [
    re.compile(r"@"),                                   # email-like
    re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)"),             # 10-digit Indian mobile-like
    re.compile(r"(?<!\d)[2-9]\d{3}\s?\d{4}\s?\d{4}(?!\d)"),  # Aadhaar-like
    re.compile(r"[A-Z]{5}\d{4}[A-Z]"),                  # PAN-like
]


class ConfigError(Exception):
    pass


class VerificationError(Exception):
    pass


class ConflictError(Exception):
    pass


def emit_metric(name, value, unit="Count", service="consent-webhook"):
    """CloudWatch Embedded Metric Format line."""
    print(json.dumps({
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": "ConsentIntegration",
                "Dimensions": [["Service"]],
                "Metrics": [{"Name": name, "Unit": unit}],
            }],
        },
        "Service": service,
        name: value,
    }))


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ------------------------------------------------------------------ key handling
_KEYS = {"loaded_at": 0.0, "forced_at": 0.0, "keys": {}}


def _load_key_material():
    raw = os.environ.get("CM_PUBLIC_KEYS_JSON")
    if not raw:
        secret_id = os.environ.get("CM_PUBLIC_KEYS_SECRET_ID")
        if not secret_id:
            raise ConfigError("Set CM_PUBLIC_KEYS_SECRET_ID (or CM_PUBLIC_KEYS_JSON for local tests)")
        import boto3
        raw = boto3.client("secretsmanager").get_secret_value(SecretId=secret_id)["SecretString"]
    data = json.loads(raw)
    keys = data.get("keys", data)
    if not isinstance(keys, dict) or not keys:
        raise ConfigError("Public key source is empty or malformed")
    return keys


def get_public_key(kid, _force=False):
    ttl = int(os.environ.get("KEY_CACHE_SECONDS", "300"))
    now = time.time()
    if _force or not _KEYS["keys"] or now - _KEYS["loaded_at"] > ttl:
        if _force:
            if now - _KEYS["forced_at"] < 10:  # throttle refresh by unknown key IDs
                raise VerificationError("unknown key id")
            _KEYS["forced_at"] = now
        _KEYS["keys"] = _load_key_material()
        _KEYS["loaded_at"] = now
    pem = _KEYS["keys"].get(kid)
    if pem is None:
        if not _force:
            return get_public_key(kid, _force=True)  # one refresh to pick up a rotated key
        raise VerificationError("unknown key id")
    return serialization.load_pem_public_key(pem.encode("utf-8"))


# ------------------------------------------------------------------ verification
def verify_signature(raw_body, headers, now=None):
    """Verify over raw bytes BEFORE any parsing. Returns the key id on success."""
    h = {str(k).lower(): v for k, v in (headers or {}).items()}
    kid, ts, sig = h.get("x-key-id"), h.get("x-timestamp"), h.get("x-signature")
    if not (kid and ts and sig):
        raise VerificationError("missing signature headers")
    try:
        ts_int = int(ts)
    except ValueError:
        raise VerificationError("bad timestamp") from None
    skew = int(os.environ.get("MAX_CLOCK_SKEW_SECONDS", "300"))
    if abs((now if now is not None else time.time()) - ts_int) > skew:
        raise VerificationError("timestamp outside allowed window")
    try:
        sig_bytes = b64url_decode(sig)
    except Exception:
        raise VerificationError("bad signature encoding") from None

    key = get_public_key(kid)
    message = ts.encode("ascii") + b"." + raw_body
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):  # algorithm chosen by key type, not by input
            if len(sig_bytes) == 64:  # raw r||s -> DER
                sig_bytes = encode_dss_signature(
                    int.from_bytes(sig_bytes[:32], "big"), int.from_bytes(sig_bytes[32:], "big"))
            key.verify(sig_bytes, message, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(sig_bytes, message, padding.PKCS1v15(), hashes.SHA256())
        else:
            raise VerificationError("unsupported key type")
    except InvalidSignature:
        raise VerificationError("signature mismatch") from None
    return kid


# ------------------------------------------------------------------ validation
def _parse_ts(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def validate_event(doc):
    """Return a list of validation errors (empty list means valid)."""
    errors = []
    if not isinstance(doc, dict):
        return ["body must be a JSON object"]

    def need(cond, msg):
        if not cond:
            errors.append(msg)

    need(isinstance(doc.get("schema_version"), str), "schema_version required")
    need(isinstance(doc.get("event_id"), str) and UUID_RE.match(doc.get("event_id", "")), "event_id must be a UUID")
    need(doc.get("event_type") in EVENT_TYPES, "event_type invalid")
    try:
        _parse_ts(doc.get("occurred_at"))
    except (ValueError, TypeError):
        errors.append("occurred_at must be ISO-8601")

    art = doc.get("artefact")
    if not isinstance(art, dict):
        return errors + ["artefact object required"]
    need(isinstance(art.get("artefact_id"), str) and UUID_RE.match(art.get("artefact_id", "")), "artefact_id must be a UUID")
    need(isinstance(art.get("version"), int) and not isinstance(art.get("version"), bool) and art["version"] >= 1,
         "version must be an integer >= 1")
    ref = art.get("data_principal_ref")
    need(isinstance(ref, str) and 0 < len(ref) <= 128, "data_principal_ref required (max 128 chars)")
    if isinstance(ref, str) and any(p.search(ref) for p in PII_LIKE):
        errors.append("data_principal_ref looks like a direct identifier; opaque tokens only")
    expected = os.environ.get("DATA_FIDUCIARY_ID")
    if expected:
        need(art.get("data_fiduciary_id") == expected, "data_fiduciary_id does not match this fiduciary")

    etype = doc.get("event_type")
    if etype in ("CONSENT_GRANTED", "CONSENT_MODIFIED"):
        purposes = art.get("purposes")
        need(isinstance(purposes, list) and len(purposes) > 0, "purposes required")
        if isinstance(purposes, list):
            for p in purposes:
                need(isinstance(p, dict) and p.get("purpose_code"), "each purpose needs purpose_code")
        notice = art.get("notice")
        need(isinstance(notice, dict) and notice.get("notice_id") and notice.get("notice_hash"),
             "notice.notice_id and notice.notice_hash required")
    if etype == "CONSENT_WITHDRAWN":
        w = doc.get("withdrawal")
        need(isinstance(w, dict) and w.get("effective_at"), "withdrawal.effective_at required")
    return errors


# ------------------------------------------------------------------ receiver
def _response(status, body, headers=None):
    return {"statusCode": status, "headers": {"Content-Type": "application/json", **(headers or {})},
            "body": json.dumps(body)}


def _body_bytes(event):
    body = event.get("body") or ""
    return base64.b64decode(body) if event.get("isBase64Encoded") else body.encode("utf-8")


def receiver_handler(event, _context):
    try:
        raw = _body_bytes(event)
        if len(raw) > int(os.environ.get("MAX_BODY_BYTES", "65536")):
            return _response(413, {"error": "payload_too_large"})
        headers = event.get("headers") or {}
        try:
            kid = verify_signature(raw, headers)
        except VerificationError as exc:
            LOG.warning("SIGNATURE_VERIFICATION_FAILED reason=%s", exc)  # reason stays in logs only
            return _response(401, {"error": "unauthorised"})
        doc = json.loads(raw)
        errors = validate_event(doc)
        if errors:
            return _response(400, {"error": "invalid_payload", "details": errors})

        import boto3
        sqs = boto3.client("sqs")
        h = {str(k).lower(): v for k, v in headers.items()}
        art = doc["artefact"]
        message = {
            "event": doc,
            "evidence": {
                "key_id": kid, "timestamp": h.get("x-timestamp"), "signature": h.get("x-signature"),
                "raw_body_b64": base64.b64encode(raw).decode("ascii"),
                "body_sha256": hashlib.sha256(raw).hexdigest(),
                "consent_manager_id": (doc.get("consent_manager") or {}).get("id", ""),
            },
            "received_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        sqs.send_message(
            QueueUrl=os.environ["QUEUE_URL"],
            MessageBody=json.dumps(message),
            MessageGroupId=art["artefact_id"],                        # per-artefact ordering
            MessageDeduplicationId=f"{art['artefact_id']}:{doc['event_id']}"[:128],
        )
        return _response(202, {"status": "accepted", "event_id": doc["event_id"]})
    except json.JSONDecodeError:
        return _response(400, {"error": "invalid_json"})
    except ConfigError:
        LOG.exception("Receiver configuration error")
        return _response(503, {"error": "temporarily_unavailable"}, {"Retry-After": "30"})
    except Exception:  # boto3 ClientError and anything unexpected: ask the CM to retry
        LOG.exception("Receiver failure")
        return _response(503, {"error": "temporarily_unavailable"}, {"Retry-After": "30"})


# ------------------------------------------------------------------ worker
_STATUS_BY_EVENT = {
    "CONSENT_GRANTED": "ACTIVE", "CONSENT_MODIFIED": "ACTIVE", "CONSENT_DENIED": "DENIED",
    "CONSENT_WITHDRAWN": "WITHDRAWN", "CONSENT_EXPIRED": "EXPIRED",
}


def _clients():
    import boto3
    return boto3.client("dynamodb"), boto3.client("lambda"), boto3.client("events"), boto3.client("kms")


def _get_state(ddb, table, artefact_id):
    item = ddb.get_item(TableName=table, Key={"artefact_id": {"S": artefact_id}}, ConsistentRead=True).get("Item")
    if not item:
        return None
    return {"last_version": int(item["last_version"]["N"]), "last_event_id": item["last_event_id"]["S"],
            "status": item["status"]["S"]}


def process_message(msg):
    """Idempotent processing. Every step is safe to repeat (at-least-once)."""
    doc, evidence = msg["event"], msg["evidence"]
    art = doc["artefact"]
    artefact_id, version, event_id, etype = art["artefact_id"], art["version"], doc["event_id"], doc["event_type"]
    table = os.environ["STATE_TABLE"]
    ddb, lam, events, kms = _clients()

    state = _get_state(ddb, table, artefact_id)
    if state:
        if state["last_event_id"] == event_id:
            LOG.info("DUPLICATE event_id=%s ignored", event_id)
            return "DUPLICATE"
        if version < state["last_version"]:
            LOG.info("STALE event_id=%s version=%s < %s ignored", event_id, version, state["last_version"])
            emit_metric("StaleEventsIgnored", 1, service="consent-worker")
            return "STALE"
        if version == state["last_version"]:
            raise ConflictError(f"version tie for artefact {artefact_id} v{version} with a different event")

    # 1. Append to the Chapter 6 ledger through the adapter (idempotent on event_id).
    payload = {
        "contract": "consent-ledger-append/v1", "event_id": event_id, "event_type": etype,
        "artefact_id": artefact_id, "artefact_version": version,
        "data_principal_ref": art["data_principal_ref"], "purposes": art.get("purposes", []),
        "notice": art.get("notice", {}), "validity": art.get("validity", {}),
        "withdrawal": doc.get("withdrawal", {}), "occurred_at": doc["occurred_at"], "evidence": evidence,
    }
    resp = lam.invoke(FunctionName=os.environ["LEDGER_WRITER_ARN"], InvocationType="RequestResponse",
                      Payload=json.dumps(payload).encode("utf-8"))
    body = json.loads(resp["Payload"].read() or b"{}")
    if resp.get("FunctionError") or "ledger_ref" not in body:
        raise RuntimeError(f"ledger writer failed for event {event_id}")
    ledger_ref = str(body["ledger_ref"])

    # 2. Seal a receipt with KMS so our processing record is tamper-evident.
    processed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    receipt = json.dumps({"event_id": event_id, "artefact_id": artefact_id, "version": version,
                          "event_type": etype, "ledger_ref": ledger_ref, "processed_at": processed_at},
                         sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(receipt.encode("utf-8")).digest()
    seal = kms.sign(KeyId=os.environ["SEAL_KEY_ID"], Message=digest, MessageType="DIGEST",
                    SigningAlgorithm="ECDSA_SHA_256")["Signature"]

    # 3. Tell downstream consumers to stop processing (withdrawal / expiry).
    if etype in ("CONSENT_WITHDRAWN", "CONSENT_EXPIRED"):
        detail_type = "ConsentWithdrawn" if etype == "CONSENT_WITHDRAWN" else "ConsentExpired"
        result = events.put_events(Entries=[{
            "Source": "consent.integration", "DetailType": detail_type,
            "EventBusName": os.environ["EVENT_BUS_NAME"],
            "Detail": json.dumps({"event_id": event_id, "artefact_id": artefact_id, "version": version,
                                  "data_principal_ref": art["data_principal_ref"],
                                  "purpose_codes": (doc.get("withdrawal") or {}).get("purpose_codes", []),
                                  "ledger_ref": ledger_ref, "occurred_at": doc["occurred_at"]}),
        }])
        if result.get("FailedEntryCount"):
            raise RuntimeError("EventBridge rejected the withdrawal event")
        try:
            latency = (datetime.now(timezone.utc) - _parse_ts(doc["occurred_at"])).total_seconds()
            emit_metric("WithdrawalLatencySeconds", max(latency, 0), "Seconds", "consent-worker")
        except (ValueError, TypeError):
            pass

    # 4. Advance state only if nobody advanced it further in the meantime.
    try:
        ddb.put_item(
            TableName=table,
            Item={"artefact_id": {"S": artefact_id}, "last_version": {"N": str(version)},
                  "last_event_id": {"S": event_id}, "status": {"S": _STATUS_BY_EVENT[etype]},
                  "ledger_ref": {"S": ledger_ref}, "receipt": {"S": receipt},
                  "receipt_seal": {"S": base64.b64encode(seal).decode("ascii")},
                  "updated_at": {"S": processed_at}},
            ConditionExpression="attribute_not_exists(artefact_id) OR last_version < :v",
            ExpressionAttributeValues={":v": {"N": str(version)}},
        )
    except ddb.exceptions.ConditionalCheckFailedException:
        LOG.info("State already advanced beyond v%s for %s", version, artefact_id)
    return "PROCESSED"


def worker_handler(event, _context):
    """SQS FIFO batch handler. After the first failure, report every remaining message in the batch
    so that ordering within a message group is preserved on retry."""
    failures, failed = [], False
    for record in event.get("Records", []):
        if failed:
            failures.append({"itemIdentifier": record["messageId"]})
            continue
        try:
            outcome = process_message(json.loads(record["body"]))
            LOG.info("message=%s outcome=%s", record["messageId"], outcome)
        except Exception:
            LOG.exception("Processing failed for message %s", record["messageId"])
            failed = True
            failures.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failures}


# ------------------------------------------------------------------ self-test
def _self_test():
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: F401

    priv = ec.generate_private_key(ec.SECP256R1())
    pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    os.environ["CM_PUBLIC_KEYS_JSON"] = json.dumps({"keys": {"test-kid": pem}})
    os.environ["DATA_FIDUCIARY_ID"] = "fiduciary-test"

    event = {
        "schema_version": "0.1-illustrative", "event_id": str(uuid.uuid4()), "event_type": "CONSENT_GRANTED",
        "occurred_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "consent_manager": {"id": "sandbox-cm"},
        "artefact": {
            "artefact_id": str(uuid.uuid4()), "version": 1, "data_principal_ref": "dp_tok_abc123",
            "data_fiduciary_id": "fiduciary-test",
            "purposes": [{"purpose_code": "PERSONALISED_OFFERS", "description": "Offers", "data_categories": []}],
            "notice": {"notice_id": "n-1", "notice_version": "1", "notice_hash": "0" * 64},
        },
    }
    raw = json.dumps(event).encode()

    def sign(body, ts):
        sig = priv.sign(ts.encode() + b"." + body, ec.ECDSA(hashes.SHA256()))
        return base64.urlsafe_b64encode(sig).rstrip(b"=").decode()

    def headers(body, ts=None, kid="test-kid"):
        ts = ts or str(int(time.time()))
        return {"X-Key-Id": kid, "X-Timestamp": ts, "X-Signature": sign(body, ts)}

    results = []

    def check(name, ok):
        results.append(ok)
        print(("PASS  " if ok else "FAIL  ") + name)

    def rejects(body, hdrs):
        try:
            verify_signature(body, hdrs)
            return False
        except VerificationError:
            return True

    check("valid signature accepted", verify_signature(raw, headers(raw)) == "test-kid")
    check("tampered body rejected", rejects(raw + b" ", headers(raw)))
    check("stale timestamp rejected", rejects(raw, headers(raw, ts=str(int(time.time()) - 3600))))
    check("unknown key id rejected", rejects(raw, headers(raw, kid="other")))
    check("missing headers rejected", rejects(raw, {}))
    check("valid event passes validation", validate_event(event) == [])

    bad = json.loads(raw)
    bad["artefact"]["data_principal_ref"] = "9876543210"
    check("direct identifier in principal ref flagged", any("direct identifier" in e for e in validate_event(bad)))
    bad = json.loads(raw)
    bad["artefact"]["version"] = 0
    check("version 0 flagged", any("version" in e for e in validate_event(bad)))
    bad = json.loads(raw)
    bad["artefact"]["data_fiduciary_id"] = "someone-else"
    check("wrong fiduciary flagged", any("fiduciary" in e for e in validate_event(bad)))
    bad = json.loads(raw)
    bad["event_type"] = "CONSENT_WITHDRAWN"
    check("withdrawal without effective_at flagged", any("effective_at" in e for e in validate_event(bad)))

    print(f"{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        logging.basicConfig(level=logging.WARNING)
        sys.exit(_self_test())
    print(__doc__)
