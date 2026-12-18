#!/usr/bin/env python3
"""governance_report.py - policy attestation and training-completion report.

Required env: AWS_REGION, IDENTITY_STORE_ID, POLICY_TABLE, ATTEST_TABLE,
              TRAINING_TABLE, REQUIREMENTS_TABLE, EVIDENCE_BUCKET
Optional env: TRAINING_VALID_DAYS (default 365), PERIOD_LABEL (default YYYY-Qn),
              LOCK_MODE (GOVERNANCE | COMPLIANCE | NONE; default NONE = rely on the
              bucket default), LOCK_DAYS (default 2555)

Table shapes:
  POLICY_TABLE        policy_id (hash), version (range), status, effective_date, next_review
  ATTEST_TABLE        user_id (hash), policy_key "ID#version" (range), attested_at
  TRAINING_TABLE      user_id (hash), course_id (range), completed_at (ISO timestamp)
  REQUIREMENTS_TABLE  role_group (hash: Identity Center group name), policies[], courses[]

The report contains employee identifiers: treat it as personal data and restrict access.
Usage: python3 governance_report.py [--fail-under 90] [--dry-run]
"""
import argparse
import csv
import hashlib
import io
import json
import logging
import os
import sys
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

LOG = logging.getLogger("governance_report")
BOTO_CFG = Config(retries={"max_attempts": 8, "mode": "adaptive"})
OK_STATUSES = {"attested", "current"}


def env(name, default=None):
    value = os.environ.get(name, default)
    if value is None:
        raise SystemExit(f"missing environment variable {name}")
    return value


def scan_all(table):
    items, kwargs = [], {}
    while True:
        resp = table.scan(**kwargs)
        items.extend(resp["Items"])
        if "LastEvaluatedKey" not in resp:
            return items
        kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def current_versions(register, today):
    """Latest published version per policy whose effective date has arrived."""
    best = {}
    for row in register:
        eff = row.get("effective_date", "")
        if row.get("status") != "published" or not eff or eff > today.isoformat():
            continue
        pid = row["policy_id"]
        if pid not in best or eff > best[pid]["effective_date"]:
            best[pid] = row
    return best


def user_names(idstore, store_id):
    names = {}
    for page in idstore.get_paginator("list_users").paginate(IdentityStoreId=store_id):
        for user in page["Users"]:
            names[user["UserId"]] = user.get("UserName", user["UserId"])
    return names


def group_members(idstore, store_id, group_name):
    try:
        gid = idstore.get_group_id(
            IdentityStoreId=store_id,
            AlternateIdentifier={"UniqueAttribute": {"AttributePath": "displayName",
                                                     "AttributeValue": group_name}})["GroupId"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            LOG.warning("group %s not found in identity store", group_name)
            return set()
        raise
    members = set()
    paginator = idstore.get_paginator("list_group_memberships")
    for page in paginator.paginate(IdentityStoreId=store_id, GroupId=gid):
        for membership in page["GroupMemberships"]:
            uid = membership["MemberId"].get("UserId")
            if uid:
                members.add(uid)
    return members


def parse_day(value):
    return date.fromisoformat(str(value)[:10])


def build_rows(today, valid_days, current, requirements, memberships, attest, training, names):
    rows = []
    for uid, groups in memberships.items():
        policies = sorted({p for g in groups for p in requirements[g].get("policies", [])})
        courses = sorted({c for g in groups for c in requirements[g].get("courses", [])})
        base = {"user": names.get(uid, uid), "groups": ";".join(sorted(groups))}
        for pid in policies:
            cur = current.get(pid)
            if cur is None:
                rows.append({**base, "kind": "policy", "item": pid, "version": "",
                             "status": "no_published_version", "evidence_date": ""})
                continue
            rec = attest.get((uid, f"{pid}#{cur['version']}"))
            rows.append({**base, "kind": "policy", "item": pid, "version": cur["version"],
                         "status": "attested" if rec else "pending",
                         "evidence_date": rec["attested_at"][:10] if rec else ""})
        for cid in courses:
            rec = training.get((uid, cid))
            if not rec:
                status, when = "not_started", ""
            else:
                done = parse_day(rec["completed_at"])
                status = "current" if (today - done).days <= valid_days else "expired"
                when = done.isoformat()
            rows.append({**base, "kind": "course", "item": cid, "version": "",
                         "status": status, "evidence_date": when})
    return rows


def summarise(rows, register, current, today):
    by_item = defaultdict(lambda: defaultdict(int))
    for r in rows:
        by_item[f"{r['kind']}:{r['item']}"][r["status"]] += 1
    total = len(rows)
    ok = sum(1 for r in rows if r["status"] in OK_STATUSES)
    all_ids = {r["policy_id"] for r in register}
    overdue = sorted(p["policy_id"] for p in current.values()
                     if p.get("next_review") and p["next_review"] < today.isoformat())
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "as_of": today.isoformat(),
        "population": len({r["user"] for r in rows}),
        "requirements_total": total,
        "requirements_met": ok,
        "completion_pct": round(100.0 * ok / total, 1) if total else 100.0,
        "by_item": {k: dict(v) for k, v in sorted(by_item.items())},
        "policies_without_published_version": sorted(all_ids - set(current)),
        "policies_past_review_date": overdue,
    }


def put_object(s3, bucket, key, body, content_type, lock_mode, lock_days):
    kwargs = {"Bucket": bucket, "Key": key, "Body": body, "ContentType": content_type}
    if lock_mode in ("GOVERNANCE", "COMPLIANCE"):
        kwargs["ObjectLockMode"] = lock_mode
        kwargs["ObjectLockRetainUntilDate"] = datetime.now(timezone.utc) + timedelta(days=lock_days)
    s3.put_object(**kwargs)  # bucket default encryption (KMS) applies


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--fail-under", type=float, default=0.0,
                        help="exit 2 if overall completion percentage is below this value")
    parser.add_argument("--dry-run", action="store_true", help="write files locally, skip upload")
    args = parser.parse_args()

    region = env("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION"))
    store_id = env("IDENTITY_STORE_ID")
    bucket = env("EVIDENCE_BUCKET")
    valid_days = int(env("TRAINING_VALID_DAYS", "365"))
    lock_mode = env("LOCK_MODE", "NONE").upper()
    lock_days = int(env("LOCK_DAYS", "2555"))
    today = datetime.now(timezone.utc).date()
    period = env("PERIOD_LABEL", f"{today.year}-Q{(today.month - 1) // 3 + 1}")

    try:
        ddb = boto3.resource("dynamodb", region_name=region, config=BOTO_CFG)
        idstore = boto3.client("identitystore", region_name=region, config=BOTO_CFG)
        s3 = boto3.client("s3", region_name=region, config=BOTO_CFG)

        register = scan_all(ddb.Table(env("POLICY_TABLE")))
        requirements = {r["role_group"]: r for r in scan_all(ddb.Table(env("REQUIREMENTS_TABLE")))}
        attest = {(r["user_id"], r["policy_key"]): r for r in scan_all(ddb.Table(env("ATTEST_TABLE")))}
        training = {(r["user_id"], r["course_id"]): r for r in scan_all(ddb.Table(env("TRAINING_TABLE")))}
        names = user_names(idstore, store_id)

        memberships = defaultdict(set)
        for group in requirements:
            for uid in group_members(idstore, store_id, group):
                memberships[uid].add(group)

        current = current_versions(register, today)
        rows = build_rows(today, valid_days, current, requirements, memberships,
                          attest, training, names)
        summary = summarise(rows, register, current, today)

        buf = io.StringIO()
        fields = ["user", "groups", "kind", "item", "version", "status", "evidence_date"]
        writer = csv.DictWriter(buf, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
        files = {
            "attestation-training.csv": (buf.getvalue().encode(), "text/csv"),
            "summary.json": (json.dumps(summary, indent=2).encode(), "application/json"),
        }
        manifest = {"period": period, "generated_at": summary["generated_at"],
                    "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)}
                              for n, (b, _) in files.items()}}
        files["manifest.json"] = (json.dumps(manifest, indent=2).encode(), "application/json")

        prefix = f"evidence/attestation-training/{period}/{summary['generated_at'][:10]}"
        for name, (body, ctype) in files.items():
            if args.dry_run:
                with open(name, "wb") as fh:
                    fh.write(body)
                LOG.info("wrote %s locally", name)
            else:
                put_object(s3, bucket, f"{prefix}/{name}", body, ctype, lock_mode, lock_days)
                LOG.info("uploaded s3://%s/%s/%s", bucket, prefix, name)

        LOG.info("completion %.1f%% (%d of %d requirements met)",
                 summary["completion_pct"], summary["requirements_met"],
                 summary["requirements_total"])
        return 2 if summary["completion_pct"] < args.fail_under else 0
    except ClientError as err:
        LOG.error("AWS error: %s", err.response["Error"]["Code"])
        return 1


if __name__ == "__main__":
    sys.exit(main())
