"""rights_worker.py - Data Principal rights worker (API handler + workflow tasks).

Personal data lives in DynamoDB/S3 (KMS-encrypted). Step Functions only ever
sees request_id, request_type and status strings. Logs carry request IDs and
error codes, never personal data.
"""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config
from botocore.exceptions import ClientError

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

REQUEST_TYPES = {"access", "correction", "erasure", "grievance",
                 "nomination_register", "nomination_invoke"}
HIGH_RISK = {"access", "erasure", "nomination_register", "nomination_invoke"}
OPEN_STATUSES = ("received", "verifying", "in_review", "incomplete", "compiled")
SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}$")


# ----------------------------------------------------------------- plumbing
def cfg(name, default=None):
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"missing environment variable {name}")
    return value


@lru_cache(maxsize=None)
def region():
    return cfg("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION"))


@lru_cache(maxsize=None)
def client(service):
    return boto3.client(service, region_name=region())


@lru_cache(maxsize=1)
def s3():
    # SigV4 is required for presigned URLs on SSE-KMS objects.
    return boto3.client("s3", region_name=region(), config=Config(signature_version="s3v4"))


@lru_cache(maxsize=None)
def ddb(env_name):
    return boto3.resource("dynamodb", region_name=region()).Table(cfg(env_name))


@lru_cache(maxsize=1)
def hmac_key():
    secret = client("secretsmanager").get_secret_value(SecretId=cfg("HMAC_SECRET_ID"))
    return secret["SecretString"].encode()


def digest(value):
    """Keyed hash of a normalised identifier (never store raw identifiers as keys)."""
    norm = re.sub(r"\s+", "", str(value)).lower()
    return hmac.new(hmac_key(), norm.encode(), hashlib.sha256).hexdigest()


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.isoformat(timespec="seconds")


def reply(code, body):
    return {"statusCode": code,
            "headers": {"content-type": "application/json", "cache-control": "no-store"},
            "body": json.dumps(body, default=str)}


def get_req(rid):
    item = ddb("REQUESTS_TABLE").get_item(Key={"request_id": rid}, ConsistentRead=True).get("Item")
    if not item:
        raise LookupError("request not found")
    return item


def upd(rid, fields):
    names = {f"#k{i}": k for i, k in enumerate(fields)}
    values = {f":v{i}": v for i, v in enumerate(fields.values())}
    expr = "SET " + ", ".join(f"#k{i} = :v{i}" for i in range(len(fields)))
    ddb("REQUESTS_TABLE").update_item(Key={"request_id": rid}, UpdateExpression=expr,
                                      ExpressionAttributeNames=names,
                                      ExpressionAttributeValues=values)


def send_mail(to, subject, text):
    client("sesv2").send_email(
        FromEmailAddress=cfg("SES_FROM_ADDRESS"),
        Destination={"ToAddresses": [to]},
        Content={"Simple": {"Subject": {"Data": subject}, "Body": {"Text": {"Data": text}}}})


def alert(subject, payload):
    client("sns").publish(TopicArn=cfg("ALERT_TOPIC_ARN"), Subject=subject[:100],
                          Message=json.dumps(payload))


def is_fresh(claims):
    """Signed in recently with a verified email (ID token expected)."""
    try:
        age = time.time() - int(claims.get("auth_time", 0))
    except (TypeError, ValueError):
        return False
    return bool(claims) and str(claims.get("email_verified")).lower() == "true" and age < 900


# ------------------------------------------------------------------ API side
def api_intake(event, claims):
    body = json.loads(event.get("body") or "{}")
    rtype = body.get("request_type")
    identifier = (claims.get("email") or body.get("identifier") or "").strip()
    if rtype not in REQUEST_TYPES or not EMAIL.match(identifier):
        return reply(400, {"error": "invalid request"})

    subject_key = digest(identifier)
    recent = ddb("REQUESTS_TABLE").query(
        IndexName="by_subject", KeyConditionExpression=Key("subject_key").eq(subject_key),
        ScanIndexForward=False, Limit=25)["Items"]
    day_ago = iso(now() - timedelta(days=1))
    if sum(1 for r in recent if r["created_at"] >= day_ago) >= 3:
        return reply(429, {"error": "too many requests, try later"})
    for r in recent:
        if r["request_type"] == rtype and r["status"] in OPEN_STATUSES:
            # Public callers get no identifier back: it would leak someone else's request.
            return reply(202, {"message": "A request of this type is already open.",
                               "request_id": r["request_id"] if claims else None})

    changes = body.get("proposed_changes")
    changes = ({str(k)[:64]: str(v)[:500] for k, v in list(changes.items())[:20]}
               if isinstance(changes, dict) else {})
    created = now()
    rid = str(uuid.uuid4())
    item = {
        "request_id": rid, "request_type": rtype, "status": "received",
        "subject_key": subject_key, "contact": identifier,
        "authenticated_recent": is_fresh(claims),
        "details": str(body.get("details", ""))[:4000], "proposed_changes": changes,
        "created_at": iso(created),
        "due_at": iso(created + timedelta(days=int(cfg("INTERNAL_SLA_DAYS", "30")))),
        "outer_due_at": iso(created + timedelta(days=int(cfg("OUTER_SLA_DAYS", "90")))),
        "expires_at": int((created + timedelta(days=int(cfg("RECORD_RETENTION_DAYS", "1095")))).timestamp()),
    }
    ddb("REQUESTS_TABLE").put_item(Item=item, ConditionExpression="attribute_not_exists(request_id)")
    client("stepfunctions").start_execution(
        stateMachineArn=cfg("STATE_MACHINE_ARN"), name=rid,
        input=json.dumps({"request_id": rid, "request_type": rtype}))
    send_mail(identifier, "We received your KiranaKart privacy request",
              f"Reference: {rid}. We will email you if we need to verify your identity.")
    return reply(202, {"message": "Request received. Check your email.",
                       "request_id": rid if claims else None})


def issue_otp(rid, contact):
    code = f"{secrets.randbelow(10**6):06d}"
    upd(rid, {"otp_hash": digest(rid + code), "otp_expires": int(time.time()) + 1800,
              "otp_attempts": 0})
    send_mail(contact, "Your KiranaKart verification code",
              f"Code: {code}. It expires in 30 minutes. Do not share it with anyone.")


def resolve_subject(req):
    rec = ddb("IDENTITY_TABLE").get_item(Key={"identifier_hash": req["subject_key"]}).get("Item")
    if not rec:
        return {"customer_id": None, "shared_device": False}
    ids = sorted(set(rec.get("customer_ids", [])))
    if len(ids) != 1:
        return {"customer_id": None, "shared_device": True}   # ambiguous -> human
    return {"customer_id": ids[0], "shared_device": bool(rec.get("shared_device"))}


def complete_verification(rid):
    req = get_req(rid)
    status = "needs_human" if req.get("shared_device") else "verified"
    client("stepfunctions").send_task_success(
        taskToken=req["task_token"], output=json.dumps({"status": status}))
    upd(rid, {"status": "in_review" if status == "needs_human" else "received",
              "otp_hash": None})
    return status


def api_verify(event):
    rid = event["pathParameters"]["id"]
    body = json.loads(event.get("body") or "{}")
    req = get_req(rid)
    if req.get("status") != "verifying":
        return reply(404, {"error": "not found"})
    if body.get("resend"):
        if int(req.get("otp_resends", 0)) >= 3:
            return reply(429, {"error": "too many resends"})
        issue_otp(rid, req["contact"])
        ddb("REQUESTS_TABLE").update_item(Key={"request_id": rid},
                                          UpdateExpression="ADD otp_resends :one",
                                          ExpressionAttributeValues={":one": 1})
        return reply(202, {"message": "A new code was sent."})
    if int(req.get("otp_expires", 0)) < time.time():
        return reply(400, {"error": "code expired; request a new one"})
    out = ddb("REQUESTS_TABLE").update_item(
        Key={"request_id": rid}, UpdateExpression="ADD otp_attempts :one",
        ExpressionAttributeValues={":one": 1}, ReturnValues="UPDATED_NEW")
    attempts = int(out["Attributes"]["otp_attempts"])
    if attempts > 5:
        return reply(429, {"error": "too many attempts"})
    if hmac.compare_digest(str(req.get("otp_hash") or ""), digest(rid + str(body.get("code", "")))):
        complete_verification(rid)
        return reply(200, {"message": "Verified. We are processing your request."})
    if attempts >= 5:
        client("stepfunctions").send_task_success(
            taskToken=req["task_token"], output=json.dumps({"status": "failed"}))
        return reply(429, {"error": "too many attempts"})
    return reply(400, {"error": "invalid code"})


def owner_ok(req, claims):
    email = claims.get("email")
    return bool(email) and hmac.compare_digest(req["subject_key"], digest(email))


def api_status(event, claims):
    req = get_req(event["pathParameters"]["id"])
    if not owner_ok(req, claims):
        return reply(404, {"error": "not found"})
    return reply(200, {"request_id": req["request_id"], "type": req["request_type"],
                       "status": req["status"], "target_date": req["due_at"],
                       "outcome": req.get("outcome")})


def api_pack(event, claims):
    req = get_req(event["pathParameters"]["id"])
    if not owner_ok(req, claims) or req.get("status") != "closed" or not req.get("pack_key"):
        return reply(404, {"error": "not found"})
    if req["request_type"] in HIGH_RISK and not is_fresh(claims):
        return reply(401, {"error": "please sign in again to download"})
    # URLs signed with Lambda role credentials cannot outlive those credentials,
    # so keep the lifetime short and mint a new URL on every authenticated call.
    url = s3().generate_presigned_url(
        "get_object", ExpiresIn=int(cfg("PACK_URL_SECONDS", "900")),
        Params={"Bucket": cfg("PACK_BUCKET"), "Key": req["pack_key"]})
    return reply(200, {"url": url, "sha256": req.get("pack_sha256")})


# ------------------------------------------------------------- workflow tasks
def act_verify(ev):
    rid, token = ev["request_id"], ev["task_token"]
    req = get_req(rid)
    who = resolve_subject(req)
    upd(rid, {"customer_id": who["customer_id"], "shared_device": who["shared_device"],
              "task_token": token, "status": "verifying"})
    if req.get("authenticated_recent") and req["request_type"] not in HIGH_RISK:
        return {"status": complete_verification(rid)}          # tier 0
    issue_otp(rid, req["contact"])                              # tier 1 (always for high risk)
    return {"status": "challenge_sent"}


def registry_items():
    table = ddb("REGISTRY_TABLE")
    resp = table.scan()
    items = resp["Items"]
    while "LastEvaluatedKey" in resp:
        resp = table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
        items += resp["Items"]
    return items


def act_discover(ev):
    req = get_req(ev["request_id"])
    op = req["request_type"]
    if op not in {"access", "correction", "erasure"} or not req.get("customer_id"):
        return {"items": []}
    return {"items": [{"system_id": s["system_id"], "operation": op}
                      for s in registry_items() if op in s.get("operations", [])]}


# --- connectors: each returns {"status", "count", ...}; all are idempotent ----
def conn_dynamodb(op, s, cid, req):
    table = boto3.resource("dynamodb", region_name=region()).Table(s["table_name"])
    items, kwargs = [], {"KeyConditionExpression": Key(s["key_attr"]).eq(cid)}
    while True:
        resp = table.query(**kwargs)
        items += resp["Items"]
        if "LastEvaluatedKey" not in resp:
            break
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    if op == "access":
        return {"status": "ok", "count": len(items), "records": items}
    if op == "erasure":
        if s.get("legal_retention"):
            return {"status": "retained", "count": len(items), "reason": s["legal_retention"]}
        with table.batch_writer() as bw:
            for i in items:
                bw.delete_item(Key={k: i[k] for k in s["key_names"]})
        return {"status": "erased", "count": len(items)}
    changes = {k: v for k, v in (req.get("proposed_changes") or {}).items()
               if k in s.get("correctable_fields", [])}
    if not changes:
        return {"status": "not_applicable", "count": 0}
    names = {f"#f{n}": k for n, k in enumerate(changes)}
    values = {f":v{n}": v for n, v in enumerate(changes.values())}
    expr = "SET " + ", ".join(f"#f{n} = :v{n}" for n in range(len(changes)))
    for i in items:
        table.update_item(Key={k: i[k] for k in s["key_names"]}, UpdateExpression=expr,
                          ExpressionAttributeNames=names, ExpressionAttributeValues=values)
    return {"status": "corrected", "count": len(items)}


def run_athena(sql, params, database, workgroup):
    ath = client("athena")
    qid = ath.start_query_execution(
        QueryString=sql, ExecutionParameters=params,
        QueryExecutionContext={"Database": database}, WorkGroup=workgroup,
        ResultConfiguration={"OutputLocation": f"s3://{cfg('PACK_BUCKET')}/athena-results/"}
    )["QueryExecutionId"]
    deadline = time.time() + 240
    while time.time() < deadline:
        state = ath.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]["State"]
        if state == "SUCCEEDED":
            return qid
        if state in ("FAILED", "CANCELLED"):
            raise RuntimeError(f"athena query {state}")
        time.sleep(2)
    ath.stop_query_execution(QueryExecutionId=qid)
    raise TimeoutError("athena query timed out")


def athena_rows(qid, limit=50000):
    rows, header = [], None
    for page in client("athena").get_paginator("get_query_results").paginate(QueryExecutionId=qid):
        for r in page["ResultSet"]["Rows"]:
            vals = [c.get("VarCharValue") for c in r["Data"]]
            if header is None:
                header = vals
                continue
            rows.append(dict(zip(header, vals)))
            if len(rows) > limit:
                return rows[:limit], True
    return rows, False


def conn_athena(op, s, cid, req):
    # access_sql / erase_sql use one "?" placeholder for the customer ID. Verify
    # parameter quoting against your Athena engine version. Erase SQL needs a
    # table format that supports DELETE (for example Apache Iceberg).
    sql = {"access": s.get("access_sql"), "erasure": s.get("erase_sql")}.get(op)
    if not sql:
        return {"status": "not_applicable", "count": 0}
    if op == "erasure" and s.get("legal_retention"):
        return {"status": "retained", "count": 0, "reason": s["legal_retention"]}
    qid = run_athena(sql, ["'" + cid + "'"], s["database"], s.get("workgroup", "primary"))
    if op == "access":
        rows, truncated = athena_rows(qid)
        return {"status": "truncated" if truncated else "ok", "count": len(rows), "records": rows}
    return {"status": "erased", "count": 0}


def conn_manual(op, s, cid, req):
    if op == "erasure" and s.get("legal_retention"):
        return {"status": "retained", "count": 0, "reason": s["legal_retention"]}
    send_mail(s["owner_email"], f"Rights task {req['request_id']} ({op})",
              f"System {s['system_id']} needs action: {op}. Due {req['due_at']}. "
              "Use the rights task board. Do not reply with personal data.")
    return {"status": "pending_owner", "count": 0}


CONNECTORS = {"dynamodb": conn_dynamodb, "athena": conn_athena, "manual": conn_manual}


def act_execute(ev):
    rid, item = ev["request_id"], ev["item"]
    req = get_req(rid)
    cid = req.get("customer_id")
    if not cid or not SAFE_ID.match(cid):
        raise ValueError("unverified or malformed customer id")
    system = ddb("REGISTRY_TABLE").get_item(Key={"system_id": item["system_id"]})["Item"]
    result = CONNECTORS[system["kind"]](item["operation"], system, cid, req)
    key = f"work/{rid}/{system['system_id']}.json"
    s3().put_object(Bucket=cfg("PACK_BUCKET"), Key=key, ServerSideEncryption="aws:kms",
                    Body=json.dumps(result, default=str).encode())
    return {"system_id": system["system_id"], "status": result["status"],
            "records": result.get("count", 0), "work_key": key}


def act_compile(ev):
    rid = ev["request_id"]
    req = get_req(rid)
    bucket, store = cfg("PACK_BUCKET"), s3()
    registry = {s["system_id"]: s for s in registry_items()}
    systems, incomplete = [], False
    for r in ev["results"]:
        meta = registry.get(r["system_id"], {})
        body = {}
        if r.get("work_key"):
            with store.get_object(Bucket=bucket, Key=r["work_key"])["Body"] as stream:
                body = json.load(stream)
        incomplete = incomplete or r["status"] in ("pending_owner", "error", "truncated")
        systems.append({
            "system": meta.get("display_name", r["system_id"]),
            "purpose": meta.get("purpose"),
            # s.11(2)-type disclosures are excluded without any marker in the output.
            "recipients": [x for x in meta.get("recipients", []) if not x.get("confidential_disclosure")],
            "status": r["status"], "record_count": r.get("records", 0),
            "retention_basis": body.get("reason"),
            "data": body.get("records") if req["request_type"] == "access" else None,
        })
    pack = {"request_id": rid, "request_type": req["request_type"],
            "generated_at": iso(now()), "systems": systems,
            "notes": ["Records belonging to other accounts, including accounts used on the "
                      "same device, are not included."]}
    payload = json.dumps(pack, default=str, indent=2).encode()
    key = f"packs/{rid}/{int(time.time())}.json"
    store.put_object(Bucket=bucket, Key=key, Body=payload, ServerSideEncryption="aws:kms",
                     ContentType="application/json")
    for page in store.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"work/{rid}/"):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            store.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    upd(rid, {"pack_key": key, "pack_sha256": hashlib.sha256(payload).hexdigest(),
              "status": "incomplete" if incomplete else "compiled",
              "outcome": "partially_completed" if incomplete else "completed"})
    return {"status": "incomplete" if incomplete else "complete"}


def act_notify(ev):
    rid = ev["request_id"]
    req = get_req(rid)
    outcome = req.get("outcome", "completed")
    send_mail(req["contact"], "Update on your KiranaKart privacy request",
              f"Reference {rid}: {outcome}. Sign in to the privacy portal to view the "
              "response. If you disagree with the outcome you can raise a grievance there.")
    upd(rid, {"status": "closed", "closed_at": iso(now()), "task_token": None})
    return {"closed": True}


def act_human_review(ev):
    rid = ev["request_id"]
    upd(rid, {"status": "in_review", "review_kind": ev["kind"], "review_token": ev["task_token"]})
    alert("Rights request needs review", {"request_id": rid, "kind": ev["kind"]})
    return {"queued": True}


def act_close_unverified(ev):
    rid = ev["request_id"]
    req = get_req(rid)
    upd(rid, {"status": "closed_unverified", "closed_at": iso(now()),
              "task_token": None, "otp_hash": None, "outcome": "not_verified"})
    send_mail(req["contact"], "Your KiranaKart privacy request",
              "We could not verify this request, so we have closed it. "
              "You can submit a new request at any time.")
    return {"closed": True}


def act_sla_sweep(ev):
    horizon = iso(now() + timedelta(days=int(cfg("SLA_WARN_DAYS", "5"))))
    at_risk = []
    for status in OPEN_STATUSES:
        resp = ddb("REQUESTS_TABLE").query(
            IndexName="by_status_due",
            KeyConditionExpression=Key("status").eq(status) & Key("due_at").lt(horizon))
        at_risk += [i["request_id"] for i in resp["Items"]]  # add pagination at scale
    if at_risk:
        alert("Rights requests at risk of missing target", {"request_ids": at_risk[:100],
                                                            "count": len(at_risk)})
    return {"at_risk": len(at_risk)}


def act_sla_breach(ev):
    rid = ev["request_id"]
    upd(rid, {"status": "outer_sla_breached", "closed_at": iso(now())})
    alert("Rights request breached outer limit", {"request_id": rid})
    return {"breached": True}


ACTIONS = {"verify": act_verify, "discover": act_discover, "execute": act_execute,
           "compile": act_compile, "notify": act_notify, "human_review": act_human_review,
           "close_unverified": act_close_unverified, "sla_sweep": act_sla_sweep,
           "sla_breach": act_sla_breach}


# ------------------------------------------------------------------ handler
def lambda_handler(event, context):
    if "action" in event:                       # Step Functions / EventBridge
        try:
            return ACTIONS[event["action"]](event)
        except ClientError as err:
            LOG.error("aws error action=%s code=%s", event["action"], err.response["Error"]["Code"])
            raise
    route = event.get("routeKey", "")
    claims = (event.get("requestContext", {}).get("authorizer", {})
              .get("jwt", {}).get("claims", {})) or {}
    try:
        if route in ("POST /requests", "POST /public/requests"):
            return api_intake(event, claims)
        if route == "POST /public/requests/{id}/verify":
            return api_verify(event)
        if route == "GET /requests/{id}":
            return api_status(event, claims)
        if route == "GET /requests/{id}/pack":
            return api_pack(event, claims)
        return reply(404, {"error": "not found"})
    except LookupError:
        return reply(404, {"error": "not found"})
    except ValueError:                          # includes JSON decode errors
        return reply(400, {"error": "invalid request"})
    except Exception:
        LOG.exception("unhandled error route=%s", route)
        return reply(500, {"error": "internal error"})


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run a worker action locally")
    parser.add_argument("--action", required=True, choices=["discover", "execute", "sla_sweep"])
    parser.add_argument("--request-id")
    parser.add_argument("--item", help='JSON, e.g. {"system_id":"orders","operation":"access"}')
    args = parser.parse_args()
    event = {"action": args.action, "request_id": args.request_id}
    if args.item:
        event["item"] = json.loads(args.item)
    print(json.dumps(ACTIONS[args.action](event), default=str, indent=2))
