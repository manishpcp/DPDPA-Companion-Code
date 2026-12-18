#!/usr/bin/env python3
"""consent_handler.py - parental-consent workflow (DPDPA s.9; Rules 10 and 11).

Actions (Step Functions / Scheduler): create_request, notify_parent, record_consent,
apply_entitlements, expire_request, deny_request, sweep_expiry.
HTTP API routes: POST /consent/callback, POST /consent/revoke.
Cognito trigger: pre_token_handler (adds derived claims).

Never log tokens, e-mail addresses or identity details. Replace validate_parent_assertion()
with your verification provider's real validation before production use.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from functools import lru_cache
from typing import Any, Optional

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("consent_handler")
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

REQUESTS_TABLE = os.environ.get("REQUESTS_TABLE", "")
RECORDS_TABLE = os.environ.get("RECORDS_TABLE", "")
EVENTS_TOPIC_ARN = os.environ.get("EVENTS_TOPIC_ARN", "")
USER_POOL_ID = os.environ.get("USER_POOL_ID", "")
HMAC_SECRET_ARN = os.environ.get("HMAC_SECRET_ARN", "")
NOTICE_FROM = os.environ.get("PARENT_NOTICE_FROM", "")
VERIFY_BASE_URL = os.environ.get("VERIFICATION_BASE_URL", "")
VALIDITY_DAYS = int(os.environ.get("CONSENT_VALIDITY_DAYS", "365"))
PENDING_DAYS = int(os.environ.get("PENDING_TTL_DAYS", "7"))

NO_RETRY_CODES = {"TaskTimedOut", "TaskDoesNotExist", "InvalidToken"}


# ----------------------------- helpers -----------------------------
def now() -> int:
    return int(time.time())


@lru_cache(maxsize=None)
def client(name: str):
    return boto3.client(name)


@lru_cache(maxsize=None)
def table(name: str):
    return boto3.resource("dynamodb").Table(name)


@lru_cache(maxsize=1)
def _secret() -> dict[str, str]:
    resp = client("secretsmanager").get_secret_value(SecretId=HMAC_SECRET_ARN)
    return json.loads(resp["SecretString"])


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(key_name: str, body: str) -> str:
    return _b64(hmac.new(_secret()[key_name].encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest())


def sign_token(payload: dict[str, Any]) -> str:
    body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    return f"{body}.{_mac('link_hmac_key', body)}"


def verify_token(token: str, expected_type: str) -> dict[str, Any]:
    try:
        body, sig = token.split(".", 1)
        if not hmac.compare_digest(sig, _mac("link_hmac_key", body)):
            raise ValueError("bad signature")
        payload = json.loads(_unb64(body))
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        raise ValueError("invalid token") from exc
    if payload.get("typ") != expected_type or int(payload.get("exp", 0)) < now():
        raise ValueError("invalid or expired token")
    return payload


def validate_parent_assertion(assertion: str, expected_parent: str) -> dict[str, str]:
    """STUB: validate a signed assertion from your verification broker.

    Replace with the provider SDK / JWKS verification. Required claims here:
    parent_subject_id, adult (true), method, assurance, exp. Only the outcome is kept;
    no identity document data is stored.
    """
    try:
        body, sig = assertion.split(".", 1)
        if not hmac.compare_digest(sig, _mac("broker_hmac_key", body)):
            raise ValueError("bad assertion signature")
        claims = json.loads(_unb64(body))
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        raise ValueError("invalid assertion") from exc
    if claims.get("parent_subject_id") != expected_parent or claims.get("adult") is not True:
        raise ValueError("assertion does not satisfy the parent check")
    if int(claims.get("exp", 0)) < now():
        raise ValueError("assertion expired")
    return {"method": str(claims.get("method", "unknown")), "assurance": str(claims.get("assurance", "unknown"))}


def publish_event(event_type: str, detail: dict[str, Any], must_succeed: bool = False) -> None:
    if not EVENTS_TOPIC_ARN:
        return
    try:
        client("sns").publish(
            TopicArn=EVENTS_TOPIC_ARN,
            Message=json.dumps({"type": event_type, "at_epoch": now(), "detail": detail}),
            MessageAttributes={"event_type": {"DataType": "String", "StringValue": event_type}},
        )
    except (ClientError, BotoCoreError) as exc:
        LOG.error("Event publish failed type=%s: %s", event_type, exc)
        if must_succeed:
            raise


def set_cognito_state(username: Optional[str], state: str, exp: Optional[int] = None) -> None:
    """Update consent attributes on the child's Cognito user, if the child has a login."""
    if not username or not USER_POOL_ID:
        return
    attrs = [{"Name": "custom:age_band", "Value": "UNDER_18"},
             {"Name": "custom:consent_state", "Value": state}]
    if exp is not None:
        attrs.append({"Name": "custom:consent_exp", "Value": str(exp)})
    client("cognito-idp").admin_update_user_attributes(
        UserPoolId=USER_POOL_ID, Username=username, UserAttributes=attrs)


def _resp(status: int, body: dict[str, Any]) -> dict[str, Any]:
    return {"statusCode": status, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


# ----------------------------- workflow actions -----------------------------
def create_request(ctx: dict[str, Any]) -> dict[str, Any]:
    required = ("child_subject_id", "parent_subject_id", "parent_username", "purposes", "notice_version")
    missing = [k for k in required if not ctx.get(k)]
    if missing:
        raise ValueError(f"missing fields: {missing}")
    if not isinstance(ctx["purposes"], list) or not all(isinstance(p, str) for p in ctx["purposes"]):
        raise ValueError("purposes must be a list of strings")
    if ctx["child_subject_id"] == ctx["parent_subject_id"]:
        raise ValueError("child and parent must differ")
    request_id = ctx.get("request_id") or uuid.uuid4().hex
    created = now()
    item: dict[str, Any] = {
        "request_id": request_id,
        "child_subject_id": ctx["child_subject_id"],
        "parent_subject_id": ctx["parent_subject_id"],
        "parent_username": ctx["parent_username"],
        "purposes": sorted(set(ctx["purposes"])),
        "notice_version": ctx["notice_version"],
        "guardian_kind": ctx.get("guardian_kind", "PARENT"),
        "status": "PENDING",
        "created_at_epoch": created,
        "ttl_epoch": created + PENDING_DAYS * 86400,
    }
    if ctx.get("child_cognito_username"):
        item["child_cognito_username"] = ctx["child_cognito_username"]
    try:
        table(REQUESTS_TABLE).put_item(Item=item, ConditionExpression="attribute_not_exists(request_id)")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
    return {**ctx, "request_id": request_id, "request_expires_epoch": item["ttl_epoch"]}


def notify_parent(ctx: dict[str, Any], task_token: str) -> dict[str, Any]:
    rid = ctx["request_id"]
    sfn = client("stepfunctions")

    def fail(error: str, cause: str) -> dict[str, Any]:
        sfn.send_task_failure(taskToken=task_token, error=error, cause=cause[:200])
        return {"notified": False, "reason": error}

    try:
        table(REQUESTS_TABLE).update_item(
            Key={"request_id": rid},
            UpdateExpression="SET task_token = :t",
            ConditionExpression="#s = :p",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":t": task_token, ":p": "PENDING"},
        )
        user = client("cognito-idp").admin_get_user(UserPoolId=USER_POOL_ID, Username=ctx["parent_username"])
        attrs = {a["Name"]: a["Value"] for a in user.get("UserAttributes", [])}
        email = attrs.get("email")
        if not email or attrs.get("email_verified") != "true":
            return fail("NoticeFailed", "parent has no verified e-mail")

        suppressed = True
        try:
            client("sesv2").get_suppressed_destination(EmailAddress=email)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                suppressed = False
            else:
                raise
        if suppressed:
            return fail("NoticeFailed", "parent address is suppressed")

        verify_exp = now() + PENDING_DAYS * 86400
        revoke_exp = now() + (VALIDITY_DAYS + 30) * 86400
        verify_link = f"{VERIFY_BASE_URL.rstrip('/')}/parent-consent?t={sign_token({'typ': 'verify', 'rid': rid, 'exp': verify_exp})}"
        revoke_link = f"{VERIFY_BASE_URL.rstrip('/')}/parent-revoke?t={sign_token({'typ': 'revoke', 'cid': 'cns_' + rid, 'exp': revoke_exp})}"
        purposes = "\n".join(f"  - {p}" for p in ctx["purposes"])
        body = (
            "A child profile linked to your household account needs your verified consent before we "
            "process the child's personal data.\n\n"
            f"Purposes (notice version {ctx['notice_version']}):\n{purposes}\n\n"
            f"Review and verify (valid {PENDING_DAYS} days): {verify_link}\n\n"
            "Until you verify, the profile stays restricted and we do not use it for personalisation, "
            "advertising or tracking. You can withdraw consent at any time: "
            f"{revoke_link}\n"
        )
        client("sesv2").send_email(
            FromEmailAddress=NOTICE_FROM,
            Destination={"ToAddresses": [email]},
            Content={"Simple": {"Subject": {"Data": "Action needed: consent for a child profile", "Charset": "UTF-8"},
                                "Body": {"Text": {"Data": body, "Charset": "UTF-8"}}}},
        )
        return {"notified": True}
    except (ClientError, BotoCoreError) as exc:
        LOG.error("notify_parent failed request=%s: %s", rid, exc)
        return fail("NoticeFailed", "could not deliver notice")


def record_consent(ctx: dict[str, Any]) -> dict[str, Any]:
    verification = ctx.get("verification") or {}
    granted = now()
    consent_id = f"cns_{ctx['request_id']}"  # deterministic: retries cannot duplicate
    record: dict[str, Any] = {
        "consent_id": consent_id,
        "subject_id": ctx["child_subject_id"],
        "guardian_subject_id": ctx["parent_subject_id"],
        "guardian_kind": ctx.get("guardian_kind", "PARENT"),
        "purposes": sorted(set(ctx["purposes"])),
        "notice_version": ctx["notice_version"],
        "status": "ACTIVE",
        "method": str(verification.get("method", "unknown")),
        "assurance": str(verification.get("assurance", "unknown")),
        "granted_at_epoch": granted,
        "expires_at_epoch": granted + VALIDITY_DAYS * 86400,
        "request_id": ctx["request_id"],
    }
    if ctx.get("child_cognito_username"):
        record["child_cognito_username"] = ctx["child_cognito_username"]
    try:
        table(RECORDS_TABLE).put_item(Item=record, ConditionExpression="attribute_not_exists(consent_id)")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        existing = table(RECORDS_TABLE).get_item(Key={"consent_id": consent_id}, ConsistentRead=True)["Item"]
        record["expires_at_epoch"] = int(existing["expires_at_epoch"])
    return {**ctx, "consent_id": consent_id, "expires_at_epoch": int(record["expires_at_epoch"])}


def apply_entitlements(ctx: dict[str, Any]) -> dict[str, Any]:
    set_cognito_state(ctx.get("child_cognito_username"), "ACTIVE", int(ctx["expires_at_epoch"]))
    publish_event("consent.granted", {"consent_id": ctx["consent_id"], "subject_id": ctx["child_subject_id"],
                                      "purposes": ctx["purposes"], "expires_at_epoch": int(ctx["expires_at_epoch"])})
    return {**ctx, "outcome": "GRANTED"}


def _close_request(ctx: dict[str, Any], status: str, state: str) -> dict[str, Any]:
    try:
        table(REQUESTS_TABLE).update_item(
            Key={"request_id": ctx["request_id"]},
            UpdateExpression="SET #s = :n REMOVE task_token",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":n": status},
        )
        set_cognito_state(ctx.get("child_cognito_username"), state)
    except (ClientError, BotoCoreError) as exc:
        LOG.error("close_request failed request=%s: %s", ctx.get("request_id"), exc)
        raise
    publish_event("consent.not_granted", {"request_id": ctx["request_id"], "subject_id": ctx["child_subject_id"],
                                          "reason": status}, must_succeed=True)
    return {**ctx, "outcome": status}


def expire_request(ctx: dict[str, Any]) -> dict[str, Any]:
    return _close_request(ctx, "EXPIRED", "NONE")


def deny_request(ctx: dict[str, Any]) -> dict[str, Any]:
    return _close_request(ctx, "DENIED", "DENIED")


# ----------------------------- HTTP routes -----------------------------
def handle_callback(body: dict[str, Any]) -> dict[str, Any]:
    try:
        claims = verify_token(str(body.get("token", "")), "verify")
        req = table(REQUESTS_TABLE).get_item(Key={"request_id": claims["rid"]}, ConsistentRead=True).get("Item")
        if not req or req.get("status") != "PENDING" or not req.get("task_token"):
            raise ValueError("request not pending")
        sfn = client("stepfunctions")
        decision = body.get("decision")
        if decision == "reject":
            sfn.send_task_failure(taskToken=req["task_token"], error="ParentRejected", cause="Parent declined consent")
        elif decision == "approve":
            outcome = validate_parent_assertion(str(body.get("assertion", "")), req["parent_subject_id"])
            sfn.send_task_success(taskToken=req["task_token"],
                                  output=json.dumps({**outcome, "verified_at_epoch": now()}))
        else:
            raise ValueError("unknown decision")
        return _resp(200, {"status": "accepted"})
    except ValueError:
        return _resp(400, {"error": "invalid_request"})
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        LOG.error("callback failed: %s", code)
        return _resp(400 if code in NO_RETRY_CODES else 500, {"error": "invalid_request" if code in NO_RETRY_CODES else "temporarily_unavailable"})
    except BotoCoreError as exc:
        LOG.error("callback failed: %s", exc)
        return _resp(500, {"error": "temporarily_unavailable"})


def handle_revoke(body: dict[str, Any]) -> dict[str, Any]:
    try:
        claims = verify_token(str(body.get("token", "")), "revoke")
        cid = claims["cid"]
        records = table(RECORDS_TABLE)
        try:
            item = records.update_item(
                Key={"consent_id": cid},
                UpdateExpression="SET #s = :r, revoked_at_epoch = :t",
                ConditionExpression="#s = :a",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":r": "REVOKED", ":a": "ACTIVE", ":t": now()},
                ReturnValues="ALL_NEW",
            )["Attributes"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
            item = records.get_item(Key={"consent_id": cid}, ConsistentRead=True).get("Item")
            if not item or item.get("status") != "REVOKED":
                return _resp(409, {"error": "not_active"})
            # already revoked: fall through and re-publish so a failed earlier publish is repaired
        set_cognito_state(item.get("child_cognito_username"), "REVOKED")
        publish_event("consent.revoked", {"consent_id": cid, "subject_id": item["subject_id"],
                                          "purposes": item.get("purposes", [])}, must_succeed=True)
        return _resp(200, {"status": "revoked"})
    except ValueError:
        return _resp(400, {"error": "invalid_request"})
    except (ClientError, BotoCoreError) as exc:
        LOG.error("revoke failed: %s", exc)
        return _resp(500, {"error": "temporarily_unavailable"})


# ----------------------------- scheduled sweep -----------------------------
def sweep_expiry() -> dict[str, int]:
    cutoff = now()
    expired = failed = 0
    kwargs: dict[str, Any] = {
        "IndexName": "status-expiry-index",
        "KeyConditionExpression": Key("status").eq("ACTIVE") & Key("expires_at_epoch").lte(cutoff),
    }
    records = table(RECORDS_TABLE)
    while True:
        page = records.query(**kwargs)
        for item in page.get("Items", []):
            try:
                records.update_item(
                    Key={"consent_id": item["consent_id"]},
                    UpdateExpression="SET #s = :e, expired_at_epoch = :t",
                    ConditionExpression="#s = :a",
                    ExpressionAttributeNames={"#s": "status"},
                    ExpressionAttributeValues={":e": "EXPIRED", ":a": "ACTIVE", ":t": cutoff},
                )
                set_cognito_state(item.get("child_cognito_username"), "EXPIRED")
                publish_event("consent.expired", {"consent_id": item["consent_id"], "subject_id": item["subject_id"]})
                expired += 1
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                    continue
                failed += 1
                LOG.error("expiry failed consent=%s: %s", item.get("consent_id"), exc)
        if "LastEvaluatedKey" not in page:
            break
        kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    LOG.info("sweep complete expired=%d failed=%d", expired, failed)
    if failed:
        raise RuntimeError(f"{failed} consent(s) failed to expire; scheduler will retry")
    return {"expired": expired, "failed": failed}


# ----------------------------- entry points -----------------------------
def lambda_handler(event: dict[str, Any], context: Any) -> Any:
    if "routeKey" in event:  # API Gateway HTTP API (payload v2)
        try:
            raw = event.get("body") or "{}"
            if event.get("isBase64Encoded"):
                raw = base64.b64decode(raw).decode("utf-8")
            body = json.loads(raw)
        except (ValueError, json.JSONDecodeError):
            return _resp(400, {"error": "invalid_request"})
        if event["routeKey"] == "POST /consent/callback":
            return handle_callback(body)
        if event["routeKey"] == "POST /consent/revoke":
            return handle_revoke(body)
        return _resp(404, {"error": "not_found"})

    action = event.get("action")
    ctx = event.get("context", {})
    if action == "create_request":
        return create_request(ctx)
    if action == "notify_parent":
        return notify_parent(ctx, event["task_token"])
    if action == "record_consent":
        return record_consent(ctx)
    if action == "apply_entitlements":
        return apply_entitlements(ctx)
    if action == "expire_request":
        return expire_request(ctx)
    if action == "deny_request":
        return deny_request(ctx)
    if action == "sweep_expiry":
        return sweep_expiry()
    raise ValueError(f"unknown action: {action}")


def pre_token_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Cognito pre token generation (V1): add derived, fail-safe claims (string values only)."""
    attrs = event.get("request", {}).get("userAttributes", {})
    age_band = attrs.get("custom:age_band", "UNKNOWN")
    state = attrs.get("custom:consent_state", "NONE")
    try:
        exp = int(attrs.get("custom:consent_exp") or 0)
    except ValueError:
        exp = 0
    consent_ok = state == "ACTIVE" and exp > now()
    restricted = age_band == "UNDER_18" and not consent_ok
    event.setdefault("response", {})["claimsOverrideDetails"] = {
        "claimsToAddOrOverride": {
            "restricted_mode": "true" if restricted else "false",
            "age_band_effective": age_band,
            "minor_flags_off": "true" if age_band == "UNDER_18" else "false",
        }
    }
    return event
