#!/usr/bin/env python3
"""
dpia_register.py â€” DPIA register with separation of duties, plus a model inventory.

Environment variables (no values are hard-coded):
  AWS_REGION        e.g. ap-south-1
  DPIA_TABLE        DynamoDB table for DPIAs      (terraform output dpia_table)
  MODEL_TABLE       DynamoDB table for models     (terraform output model_table)
  EVIDENCE_BUCKET   S3 bucket for evidence        (terraform output evidence_bucket)
  NOTIFY_TOPIC_ARN  optional SNS topic for notifications

Examples:
  python dpia_register.py create --system "Recommendation engine" --owner "Head of Product" \
      --purpose "Personalised product ranking" --risks risks.json --doc dpia_reco.md
  python dpia_register.py submit --id DPIA-2026-ABCD1234
  python dpia_register.py approve --id DPIA-2026-ABCD1234 --board-ref "ARC-2026-12-03"
  python dpia_register.py due --days 60
  python dpia_register.py register-model --model-id payments-risk --version 3 --owner "Head of DS" \
      --purpose "Wallet limit and COD eligibility" --adm --risk-tier HIGH \
      --dpia-id DPIA-2026-ABCD1234 --card-name payments-risk-card \
      --monitor-schedule payments-risk-monitor --guardrail-id none
  python dpia_register.py model-gaps
  python dpia_register.py export
"""
import argparse
import hashlib
import json
import logging
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("dpia_register")
SER, DES = TypeSerializer(), TypeDeserializer()
RETRY = Config(retries={"max_attempts": 8, "mode": "standard"})


def need(name):
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"Required environment variable {name} is not set")
    return value


def utcnow():
    return datetime.now(timezone.utc)


def stamp():
    return utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def ser(item):
    return {k: SER.serialize(v) for k, v in item.items() if v is not None}


def des(item):
    return {k: DES.deserialize(v) for k, v in item.items()}


class Ctx:
    """Holds AWS clients, table names and the calling identity."""

    def __init__(self):
        session = boto3.session.Session(region_name=need("AWS_REGION"))
        self.ddb = session.client("dynamodb", config=RETRY)
        self.s3 = session.client("s3", config=RETRY)
        self.sns = session.client("sns", config=RETRY)
        self.dpia_table = need("DPIA_TABLE")
        self.model_table = need("MODEL_TABLE")
        self.bucket = need("EVIDENCE_BUCKET")
        self.topic = os.environ.get("NOTIFY_TOPIC_ARN")
        self.actor = session.client("sts", config=RETRY).get_caller_identity()["Arn"]

    def notify(self, subject, message):
        if not self.topic:
            return
        try:
            self.sns.publish(TopicArn=self.topic, Subject=subject[:100], Message=message)
        except ClientError as exc:
            LOG.warning("SNS publish failed: %s", exc)


def event(dpia_id, action, actor, note=""):
    return {
        "dpia_id": dpia_id,
        "sk": f"EVENT#{stamp()}#{action}#{uuid.uuid4().hex[:6]}",
        "action": action,
        "actor": actor,
        "note": note,
        "at": stamp(),
    }


def score_risks(risks):
    """Validate 1-5 scales, compute inherent/residual scores and the overall tier."""
    scored, top = [], 0
    for risk in risks:
        lik, sev = int(risk["likelihood"]), int(risk["severity"])
        res_l = int(risk.get("residual_likelihood", lik))
        res_s = int(risk.get("residual_severity", sev))
        for value in (lik, sev, res_l, res_s):
            if not 1 <= value <= 5:
                raise ValueError(f"Risk {risk.get('id', '?')}: scores must be between 1 and 5")
        risk["inherent_score"] = lik * sev
        risk["residual_score"] = res_l * res_s
        top = max(top, risk["residual_score"])
        scored.append(risk)
    tier = "HIGH" if top >= 15 else "MEDIUM" if top >= 8 else "LOW"
    return scored, tier


def upload_evidence(ctx, dpia_id, path):
    with open(path, "rb") as handle:
        data = handle.read()
    digest = hashlib.sha256(data).hexdigest()
    key = f"dpia/{dpia_id}/{os.path.basename(path)}"
    resp = ctx.s3.put_object(Bucket=ctx.bucket, Key=key, Body=data)
    return {"s3_key": key, "s3_version_id": resp.get("VersionId", ""), "sha256": digest}


def transition(ctx, dpia_id, allowed_from, to_status, action, note="", no_self_approval=False, extra=None):
    """Atomically move a DPIA between states and append an audit event."""
    values = {":to": to_status, ":ts": stamp(), ":actor": ctx.actor}
    condition = "#s IN (" + ", ".join(f":f{i}" for i in range(len(allowed_from))) + ")"
    for i, state in enumerate(allowed_from):
        values[f":f{i}"] = state
    if no_self_approval:
        condition += " AND author_arn <> :actor"
    sets = ["#s = :to", "updated_at = :ts"]
    for name, value in (extra or {}).items():
        sets.append(f"{name} = :x_{name}")
        values[f":x_{name}"] = value
    try:
        ctx.ddb.transact_write_items(TransactItems=[
            {"Update": {
                "TableName": ctx.dpia_table,
                "Key": ser({"dpia_id": dpia_id, "sk": "META"}),
                "UpdateExpression": "SET " + ", ".join(sets),
                "ConditionExpression": condition,
                "ExpressionAttributeNames": {"#s": "status"},
                "ExpressionAttributeValues": ser(values),
            }},
            {"Put": {
                "TableName": ctx.dpia_table,
                "Item": ser(event(dpia_id, action, ctx.actor, note)),
                "ConditionExpression": "attribute_not_exists(dpia_id)",
            }},
        ])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TransactionCanceledException":
            raise SystemExit(
                "Refused: the DPIA is not in an allowed state, does not exist, "
                "or the approver is the author (separation of duties)."
            )
        raise


def get_meta(ctx, dpia_id):
    resp = ctx.ddb.get_item(TableName=ctx.dpia_table, Key=ser({"dpia_id": dpia_id, "sk": "META"}))
    if "Item" not in resp:
        raise SystemExit(f"{dpia_id} not found")
    return des(resp["Item"])


# ---------------- DPIA commands ----------------
def cmd_create(ctx, args):
    with open(args.risks, "r", encoding="utf-8") as handle:
        risks, tier = score_risks(json.load(handle))
    dpia_id = f"DPIA-{utcnow():%Y}-{uuid.uuid4().hex[:8].upper()}"
    evidence = upload_evidence(ctx, dpia_id, args.doc) if args.doc else {}
    meta = {
        "dpia_id": dpia_id, "sk": "META", "status": "DRAFT",
        "system": args.system, "purpose": args.purpose, "owner": args.owner,
        "author_arn": ctx.actor, "risk_tier": tier, "risks": risks,
        "ai_assisted": bool(args.ai_assisted), "review_months": args.review_months,
        "next_review_date": (utcnow() + timedelta(days=30 * args.review_months)).date().isoformat(),
        "created_at": stamp(), "updated_at": stamp(), "evidence": evidence,
    }
    ctx.ddb.transact_write_items(TransactItems=[
        {"Put": {"TableName": ctx.dpia_table, "Item": ser(meta),
                 "ConditionExpression": "attribute_not_exists(dpia_id)"}},
        {"Put": {"TableName": ctx.dpia_table, "Item": ser(event(dpia_id, "CREATED", ctx.actor)),
                 "ConditionExpression": "attribute_not_exists(dpia_id)"}},
    ])
    print(f"Created {dpia_id} (residual tier {tier})")


def cmd_submit(ctx, args):
    transition(ctx, args.id, ["DRAFT", "REASSESSMENT_REQUIRED", "REJECTED"],
               "PENDING_APPROVAL", "SUBMITTED", args.note or "")
    ctx.notify(f"DPIA submitted: {args.id}", f"{args.id} awaits DPO opinion and approval.")
    print(f"{args.id} submitted for approval")


def cmd_approve(ctx, args):
    meta = get_meta(ctx, args.id)
    if meta["risk_tier"] == "HIGH" and not args.board_ref:
        raise SystemExit("HIGH residual risk requires --board-ref (board or committee minute reference)")
    if meta.get("ai_assisted") and not args.confirm_human_review:
        raise SystemExit("AI-assisted DPIA: re-run with --confirm-human-review after a named human has reviewed every field")
    review = (utcnow() + timedelta(days=30 * int(meta.get("review_months", 12)))).date().isoformat()
    transition(ctx, args.id, ["PENDING_APPROVAL"], "APPROVED", "APPROVED", args.note or "",
               no_self_approval=True,
               extra={"approved_by": ctx.actor, "approved_at": stamp(),
                      "board_ref": args.board_ref or "", "next_review_date": review})
    ctx.notify(f"DPIA approved: {args.id}", f"{args.id} approved by {ctx.actor}. Next review {review}.")
    print(f"{args.id} approved; next review {review}")


def cmd_reject(ctx, args):
    transition(ctx, args.id, ["PENDING_APPROVAL"], "REJECTED", "REJECTED", args.reason,
               extra={"reject_reason": args.reason})
    print(f"{args.id} rejected")


def cmd_trigger(ctx, args):
    transition(ctx, args.id, ["APPROVED"], "REASSESSMENT_REQUIRED", "REASSESSMENT_TRIGGERED", args.reason,
               extra={"trigger_reason": args.reason})
    ctx.notify(f"DPIA re-assessment required: {args.id}", args.reason)
    print(f"{args.id} flagged for re-assessment")


def cmd_due(ctx, args):
    cutoff = (utcnow() + timedelta(days=args.days)).date().isoformat()
    resp = ctx.ddb.query(
        TableName=ctx.dpia_table, IndexName="status-index",
        KeyConditionExpression="#s = :s AND next_review_date <= :d",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues=ser({":s": "APPROVED", ":d": cutoff}),
    )
    rows = [des(i) for i in resp["Items"]]
    for row in rows:
        print(f"{row['dpia_id']}  review by {row['next_review_date']}  {row['system']}")
    print(f"{len(rows)} DPIA(s) due on or before {cutoff}")


# ---------------- Model inventory commands ----------------
def cmd_register_model(ctx, args):
    item = {
        "model_id": args.model_id, "version": str(args.version), "owner": args.owner,
        "purpose": args.purpose, "adm": bool(args.adm), "risk_tier": args.risk_tier,
        "dpia_id": args.dpia_id or "", "model_card": args.card_name or "",
        "monitor_schedule": args.monitor_schedule or "",
        "guardrail_id": "" if args.guardrail_id in (None, "none") else args.guardrail_id,
        "registered_by": ctx.actor, "registered_at": stamp(),
    }
    ctx.ddb.put_item(
        TableName=ctx.model_table, Item=ser(item),
        ConditionExpression="attribute_not_exists(model_id) AND attribute_not_exists(version)",
    )
    print(f"Registered {args.model_id} v{args.version}")


def scan_all(ctx, table):
    items, kwargs = [], {"TableName": table}
    while True:
        resp = ctx.ddb.scan(**kwargs)
        items.extend(des(i) for i in resp["Items"])
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def cmd_model_gaps(ctx, _args):
    gaps = []
    for model in scan_all(ctx, ctx.model_table):
        missing = []
        if model.get("adm"):
            for field in ("dpia_id", "model_card", "monitor_schedule"):
                if not model.get(field):
                    missing.append(field)
        if missing:
            gaps.append((model["model_id"], model["version"], missing))
    for model_id, version, missing in gaps:
        print(f"GAP  {model_id} v{version}: missing {', '.join(missing)}")
    print(f"{len(gaps)} model(s) with governance gaps")
    return 2 if gaps else 0


def cmd_export(ctx, _args):
    run = utcnow().strftime("%Y%m%dT%H%M%SZ")
    manifest = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, table in (("dpia-register", ctx.dpia_table), ("model-inventory", ctx.model_table)):
            payload = json.dumps(scan_all(ctx, table), indent=2, sort_keys=True, default=str).encode()
            key = f"exports/{run}/{name}.json"
            ctx.s3.put_object(Bucket=ctx.bucket, Key=key, Body=payload)
            manifest[key] = hashlib.sha256(payload).hexdigest()
        body = json.dumps({"generated_by": ctx.actor, "generated_at": stamp(), "sha256": manifest}, indent=2).encode()
        ctx.s3.put_object(Bucket=ctx.bucket, Key=f"exports/{run}/MANIFEST.json", Body=body)
    print(f"Exported to s3://{ctx.bucket}/exports/{run}/")


def build_parser():
    p = argparse.ArgumentParser(description="DPIA register and model inventory")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create")
    c.add_argument("--system", required=True)
    c.add_argument("--owner", required=True)
    c.add_argument("--purpose", required=True)
    c.add_argument("--risks", required=True, help="JSON file: list of risk objects")
    c.add_argument("--doc", help="DPIA document to store as evidence")
    c.add_argument("--review-months", type=int, default=12)
    c.add_argument("--ai-assisted", action="store_true")
    c.set_defaults(fn=cmd_create)

    s = sub.add_parser("submit")
    s.add_argument("--id", required=True)
    s.add_argument("--note")
    s.set_defaults(fn=cmd_submit)

    a = sub.add_parser("approve")
    a.add_argument("--id", required=True)
    a.add_argument("--board-ref")
    a.add_argument("--note")
    a.add_argument("--confirm-human-review", action="store_true")
    a.set_defaults(fn=cmd_approve)

    r = sub.add_parser("reject")
    r.add_argument("--id", required=True)
    r.add_argument("--reason", required=True)
    r.set_defaults(fn=cmd_reject)

    t = sub.add_parser("trigger")
    t.add_argument("--id", required=True)
    t.add_argument("--reason", required=True)
    t.set_defaults(fn=cmd_trigger)

    d = sub.add_parser("due")
    d.add_argument("--days", type=int, default=60)
    d.set_defaults(fn=cmd_due)

    m = sub.add_parser("register-model")
    m.add_argument("--model-id", required=True)
    m.add_argument("--version", required=True)
    m.add_argument("--owner", required=True)
    m.add_argument("--purpose", required=True)
    m.add_argument("--adm", action="store_true", help="influences decisions about individuals")
    m.add_argument("--risk-tier", choices=["LOW", "MEDIUM", "HIGH"], required=True)
    m.add_argument("--dpia-id")
    m.add_argument("--card-name")
    m.add_argument("--monitor-schedule")
    m.add_argument("--guardrail-id")
    m.set_defaults(fn=cmd_register_model)

    sub.add_parser("model-gaps").set_defaults(fn=cmd_model_gaps)
    sub.add_parser("export").set_defaults(fn=cmd_export)
    return p


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = build_parser().parse_args()
    try:
        ctx = Ctx()
        code = args.fn(ctx, args)
    except (ClientError, BotoCoreError) as exc:
        LOG.error("AWS error: %s", exc)
        return 1
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        LOG.error("Input error: %s", exc)
        return 1
    return code or 0


if __name__ == "__main__":
    sys.exit(main())
