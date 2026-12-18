#!/usr/bin/env python3
"""DPDPA exemption register: CLI and Lambda handler in one file.

Environment variables (no secrets are hardcoded):
  AWS_REGION or AWS_DEFAULT_REGION  region of the register (e.g. ap-south-1)
  REGISTER_TABLE                    DynamoDB table name
  ALERT_TOPIC_ARN                   SNS topic for alerts (Lambda / `check --notify`)
  SCAN_REGIONS                      comma-separated regions to scan for tags (optional)
  WARN_DAYS                         days before expiry to warn (default 30)
  MAX_VALIDITY_DAYS                 internal policy cap on any single entry (default 365)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(message)s",
)
LOG = logging.getLogger("exemption_register")

TAG_FLAG = "dpdp:exemption-flag"      # none | registered
TAG_ID = "dpdp:exemption-id"
INDEX_NAME = "status-expiry-index"

# Obligations that section 17(1) does not switch off (verify against the gazette text).
ALWAYS_RETAINED = [
    "S8(1) responsibility for processing",
    "S8(5) reasonable security safeguards (Rule 6)",
]

# basis -> (kind, label, needs_gazette_reference)
BASES: dict[str, tuple[str, str, bool]] = {
    "S17(1)(a)": ("exemption", "Enforcing a legal right or claim", False),
    "S17(1)(b)": ("exemption", "Judicial, quasi-judicial, regulatory or supervisory function", False),
    "S17(1)(c)": ("exemption", "Prevention, detection, investigation or prosecution of offence/contravention", False),
    "S17(1)(d)": ("exemption", "Processing of non-resident Principals under contract with a person outside India", False),
    "S17(1)(e)": ("exemption", "Court/tribunal-approved merger, demerger or arrangement", False),
    "S17(1)(f)": ("exemption", "Ascertaining financial assets of a loan defaulter (prescribed conditions)", False),
    "S17(2)(a)": ("exemption", "Notified State instrumentality", True),
    "S17(2)(b)": ("exemption", "Research, archiving or statistical purposes (Rule 16, Second Schedule)", False),
    "S17(3)": ("exemption", "Notified Data Fiduciary or class (including startups)", True),
    "S17(5)": ("exemption", "Time-limited Central Government declaration", True),
    "S7(b)": ("legitimate_use", "State subsidy/benefit/service/licence/permit (Rule 5, Second Schedule)", False),
    "S7(d)": ("legitimate_use", "Legal obligation to disclose information to the State", False),
    "S7(e)": ("legitimate_use", "Compliance with a judgment, decree or order", False),
    "S7(i)": ("legitimate_use", "Employment purposes / safeguarding employer from loss or liability", False),
}


class RegisterError(Exception):
    """Raised for validation and configuration problems."""


def _env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RegisterError(f"Missing required environment variable: {name}")
    return value


def _region() -> str:
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if not region:
        raise RegisterError("Set AWS_REGION or AWS_DEFAULT_REGION (for example ap-south-1)")
    return region


def _table():
    return boto3.resource("dynamodb", region_name=_region()).Table(_env("REGISTER_TABLE"))


def build_entry(a: argparse.Namespace) -> dict[str, Any]:
    """Validate arguments and return a register item. Fails closed."""
    if a.basis not in BASES:
        raise RegisterError(f"Unknown basis {a.basis!r}. Allowed: {', '.join(sorted(BASES))}")
    kind, label, needs_gazette = BASES[a.basis]
    today = date.today()
    try:
        expiry = date.fromisoformat(a.expiry)
    except ValueError as exc:
        raise RegisterError("--expiry must be YYYY-MM-DD") from exc
    max_days = int(os.environ.get("MAX_VALIDITY_DAYS", "365"))
    if expiry <= today:
        raise RegisterError("Expiry must be in the future")
    if (expiry - today).days > max_days:
        raise RegisterError(f"Expiry exceeds internal maximum of {max_days} days; renew instead")
    if not a.stores:
        raise RegisterError("At least one data-store ARN is required (--stores)")
    if not a.counsel_ref.strip():
        raise RegisterError("A counsel opinion or memo reference is required (--counsel-ref)")
    if needs_gazette and not a.gazette_ref:
        raise RegisterError(f"{a.basis} requires a gazette notification reference (--gazette-ref)")
    if a.basis == "S17(2)(b)" and not (a.no_individual_decision and a.second_schedule_ref):
        raise RegisterError(
            "S17(2)(b) requires --no-individual-decision and --second-schedule-ref "
            "(evidence that the Second Schedule standards are met)"
        )
    return {
        "exemption_id": f"EX-{today:%Y}-{uuid.uuid4().hex[:8].upper()}",
        "kind": kind,
        "basis": a.basis,
        "basis_label": label,
        "activity": a.activity,
        "owner": a.owner,
        "approver": a.approver,
        "counsel_ref": a.counsel_ref,
        "gazette_ref": a.gazette_ref or "",
        "second_schedule_ref": a.second_schedule_ref or "",
        "disapplied": list(a.disapplied),
        "retained": ALWAYS_RETAINED + list(a.retained or []),
        "data_store_arns": list(a.stores),
        "status": "active",
        "effective_date": today.isoformat(),
        "expiry_date": expiry.isoformat(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def add_entry(a: argparse.Namespace) -> dict[str, Any]:
    item = build_entry(a)
    _table().put_item(Item=item, ConditionExpression="attribute_not_exists(exemption_id)")
    return item


def revoke_entry(exemption_id: str, reason: str) -> None:
    _table().update_item(
        Key={"exemption_id": exemption_id},
        UpdateExpression="SET #s = :r, revoked_reason = :why, revoked_at = :ts",
        ConditionExpression="attribute_exists(exemption_id)",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":r": "revoked",
            ":why": reason,
            ":ts": datetime.now(timezone.utc).isoformat(),
        },
    )


def list_entries(status: str | None) -> list[dict[str, Any]]:
    table = _table()
    items: list[dict[str, Any]] = []
    if status:
        kwargs: dict[str, Any] = {"IndexName": INDEX_NAME, "KeyConditionExpression": Key("status").eq(status)}
        fetch = table.query
    else:
        kwargs = {}
        fetch = table.scan
    while True:
        resp = fetch(**kwargs)
        items.extend(resp.get("Items", []))
        token = resp.get("LastEvaluatedKey")
        if not token:
            return items
        kwargs["ExclusiveStartKey"] = token


def expiring_entries(warn_days: int) -> list[dict[str, Any]]:
    cutoff = (date.today() + timedelta(days=warn_days)).isoformat()
    table = _table()
    items: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {
        "IndexName": INDEX_NAME,
        "KeyConditionExpression": Key("status").eq("active") & Key("expiry_date").lte(cutoff),
    }
    while True:
        resp = table.query(**kwargs)
        items.extend(resp.get("Items", []))
        token = resp.get("LastEvaluatedKey")
        if not token:
            return items
        kwargs["ExclusiveStartKey"] = token


def expire_overdue(items: list[dict[str, Any]]) -> list[str]:
    """Flip active entries past their expiry date to 'expired'. Returns the IDs changed."""
    today = date.today().isoformat()
    changed: list[str] = []
    table = _table()
    for item in items:
        if item["expiry_date"] >= today:
            continue
        try:
            table.update_item(
                Key={"exemption_id": item["exemption_id"]},
                UpdateExpression="SET #s = :e",
                ConditionExpression="#s = :a",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":e": "expired", ":a": "active"},
            )
            changed.append(item["exemption_id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
                raise
    return changed


def reconcile(regions: list[str]) -> list[dict[str, str]]:
    """Compare resource tags with the register in both directions."""
    table = _table()
    today = date.today().isoformat()
    findings: list[dict[str, str]] = []
    seen: set[str] = set()
    for region in regions:
        client = boto3.client("resourcegroupstaggingapi", region_name=region)
        pages = client.get_paginator("get_resources").paginate(
            TagFilters=[{"Key": TAG_FLAG, "Values": ["registered"]}],
            ResourcesPerPage=100,
        )
        for page in pages:
            for res in page["ResourceTagMappingList"]:
                arn = res["ResourceARN"]
                seen.add(arn)
                tags = {t["Key"]: t["Value"] for t in res.get("Tags", [])}
                ex_id = tags.get(TAG_ID)
                if not ex_id:
                    findings.append({"resource": arn, "issue": "TAGGED_REGISTERED_BUT_NO_EXEMPTION_ID"})
                    continue
                item = table.get_item(Key={"exemption_id": ex_id}).get("Item")
                if not item:
                    findings.append({"resource": arn, "issue": "UNKNOWN_EXEMPTION_ID", "id": ex_id})
                elif item["status"] != "active":
                    findings.append({"resource": arn, "issue": f"EXEMPTION_{item['status'].upper()}", "id": ex_id})
                elif item["expiry_date"] < today:
                    findings.append({"resource": arn, "issue": "EXEMPTION_PAST_EXPIRY", "id": ex_id})
                elif arn not in item.get("data_store_arns", []):
                    findings.append({"resource": arn, "issue": "STORE_NOT_IN_EXEMPTION_SCOPE", "id": ex_id})
    for item in list_entries("active"):
        for arn in item.get("data_store_arns", []):
            if arn not in seen:
                findings.append({"resource": arn, "issue": "REGISTERED_STORE_NOT_TAGGED", "id": item["exemption_id"]})
    return findings


def _notify(subject: str, payload: dict[str, Any]) -> None:
    topic = os.environ.get("ALERT_TOPIC_ARN", "").strip()
    if not topic:
        LOG.warning("ALERT_TOPIC_ARN not set; skipping notification")
        return
    boto3.client("sns", region_name=_region()).publish(
        TopicArn=topic,
        Subject=subject[:100],
        Message=json.dumps(payload, default=str)[:200000],
    )


def run_checks(notify: bool) -> dict[str, Any]:
    warn_days = int(os.environ.get("WARN_DAYS", "30"))
    regions = [r.strip() for r in os.environ.get("SCAN_REGIONS", "").split(",") if r.strip()] or [_region()]
    soon = expiring_entries(warn_days)
    expired_now = expire_overdue(soon)
    drift = reconcile(regions)
    result = {
        "expiring_within_days": warn_days,
        "expiring": [{"id": i["exemption_id"], "basis": i["basis"], "expiry": i["expiry_date"]} for i in soon],
        "newly_expired": expired_now,
        "tag_drift": drift,
    }
    if notify and (soon or drift):
        _notify("DPDPA exemption register alert", result)
    return result


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    try:
        return run_checks(notify=True)
    except (RegisterError, ClientError, BotoCoreError):
        LOG.exception("Exemption register check failed")
        raise


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="DPDPA exemption register")
    sub = p.add_subparsers(dest="cmd", required=True)

    add = sub.add_parser("add", help="register an exemption or special-case reliance")
    add.add_argument("--basis", required=True, choices=sorted(BASES))
    add.add_argument("--activity", required=True)
    add.add_argument("--owner", required=True)
    add.add_argument("--approver", required=True)
    add.add_argument("--counsel-ref", required=True)
    add.add_argument("--expiry", required=True, help="YYYY-MM-DD")
    add.add_argument("--stores", nargs="+", required=True, help="ARNs of in-scope data stores")
    add.add_argument("--disapplied", nargs="+", required=True, help="obligations relied upon as disapplied")
    add.add_argument("--retained", nargs="*", default=[], help="extra obligations you keep voluntarily")
    add.add_argument("--gazette-ref")
    add.add_argument("--second-schedule-ref")
    add.add_argument("--no-individual-decision", action="store_true")

    lst = sub.add_parser("list", help="list entries")
    lst.add_argument("--status", choices=["active", "expired", "revoked"])

    rev = sub.add_parser("revoke", help="revoke an entry")
    rev.add_argument("--id", required=True)
    rev.add_argument("--reason", required=True)

    chk = sub.add_parser("check", help="expiry and tag-drift checks (exit 1 on findings)")
    chk.add_argument("--notify", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.cmd == "add":
            print(json.dumps(add_entry(args), indent=2, default=str))
        elif args.cmd == "list":
            print(json.dumps(list_entries(args.status), indent=2, default=str))
        elif args.cmd == "revoke":
            revoke_entry(args.id, args.reason)
            print(f"Revoked {args.id}")
        elif args.cmd == "check":
            result = run_checks(notify=args.notify)
            print(json.dumps(result, indent=2, default=str))
            return 1 if (result["expiring"] or result["tag_drift"]) else 0
    except RegisterError as exc:
        LOG.error("%s", exc)
        return 2
    except ClientError as exc:
        LOG.error("AWS error: %s", exc.response["Error"].get("Message", exc))
        return 3
    except BotoCoreError as exc:
        LOG.error("Client error: %s", exc)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
