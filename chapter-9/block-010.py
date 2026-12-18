#!/usr/bin/env python3
"""Score AWS safeguards against DPDPA Rule 6 clauses and export an evidence bundle.

Usage:
  python safeguards_score.py [--out-dir DIR] [--map FILE] [--max-findings N] [--upload]

Env:
  AWS_REGION            Region where Security Hub findings are aggregated.
  EVIDENCE_BUCKET       Required only with --upload (write-protected evidence bucket).
  EVIDENCE_KMS_KEY_ID   Optional KMS key ID or ARN for the uploaded object.
  CONTROL_MAP_FILE      Optional path to a JSON control map (same shape as DEFAULT_MAP).
Exit codes: 0 ok, 1 amber/red or coverage gaps, 2 usage error, 3 AWS error.

The clause lettering (6(1)(a)-(g)) must be verified against the gazette text.
"""
import argparse
import hashlib
import json
import os
import re
import sys
import zipfile
from collections import defaultdict
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

TOOL_VERSION = "1.0"
MIN_RETENTION_DAYS = 365
ACCOUNT_RE = re.compile(r"\b\d{12}\b")

CLAUSES = {
    "6(1)(a)": "Encryption, obfuscation, masking or virtual tokens",
    "6(1)(b)": "Access control to computer resources",
    "6(1)(c)": "Visibility through logs, monitoring and review",
    "6(1)(d)": "Continuity, for example backups",
    "6(1)(e)": "Retention of logs and data for one year",
    "6(1)(f)": "Processor contract provisions (manual evidence)",
    "6(1)(g)": "Technical and organisational measures",
}

# Security Hub control IDs. Validated at run time against the live catalogue.
DEFAULT_MAP = {
    "6(1)(a)": ["S3.5", "S3.17", "RDS.3", "EC2.7", "KMS.4", "EFS.1", "SQS.1"],
    "6(1)(b)": ["IAM.1", "IAM.3", "IAM.4", "IAM.5", "IAM.6", "IAM.9", "S3.1", "S3.8", "RDS.2", "EC2.19",
                "DIRECT.ROOT_MFA", "DIRECT.ROOT_KEYS", "DIRECT.S3_ACCOUNT_BPA"],
    "6(1)(c)": ["CloudTrail.1", "CloudTrail.2", "CloudTrail.4", "GuardDuty.1", "Config.1", "EC2.6", "S3.9",
                "DIRECT.TRAIL"],
    "6(1)(d)": ["RDS.11", "DynamoDB.2", "S3.14", "EFS.2", "Backup.1", "DIRECT.BACKUP_PLAN"],
    "6(1)(e)": ["CloudWatch.16", "DIRECT.LOG_RETENTION"],
    "6(1)(f)": [],
    "6(1)(g)": ["Inspector.1", "Inspector.2", "SSM.1", "SSM.2"],
}


def mask(text):
    return ACCOUNT_RE.sub("<account>", text or "")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ catalogue validation
def known_control_ids(sh):
    ids, token = set(), None
    while True:
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = sh.list_security_control_definitions(**kwargs)
        for d in resp.get("SecurityControlDefinitions", []):
            ids.add(d["SecurityControlId"])
        token = resp.get("NextToken")
        if not token:
            return ids


def validate_map(control_map, catalogue):
    problems = []
    for clause, controls in control_map.items():
        if clause not in CLAUSES:
            problems.append({"clause": clause, "issue": "unknown clause label"})
        for cid in controls:
            if not cid.startswith("DIRECT.") and cid not in catalogue:
                problems.append({"clause": clause, "control": cid, "issue": "not in Security Hub catalogue"})
    return problems


# ------------------------------------------------------------------ Security Hub findings
def collect_findings(sh, max_findings):
    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "ComplianceStatus": [{"Value": "PASSED", "Comparison": "EQUALS"},
                             {"Value": "FAILED", "Comparison": "EQUALS"}],
    }
    tally = defaultdict(lambda: {"PASSED": 0, "FAILED": 0})
    failed_examples = defaultdict(list)
    seen = 0
    for page in sh.get_paginator("get_findings").paginate(Filters=filters, PaginationConfig={"PageSize": 100}):
        for f in page.get("Findings", []):
            seen += 1
            comp = f.get("Compliance", {})
            cid = comp.get("SecurityControlId") or f.get("ProductFields", {}).get("ControlId")
            status = comp.get("Status")
            if not cid or status not in ("PASSED", "FAILED"):
                continue
            tally[cid][status] += 1
            if status == "FAILED" and len(failed_examples[cid]) < 5:
                res = (f.get("Resources") or [{}])[0]
                failed_examples[cid].append({
                    "control_id": cid,
                    "severity": f.get("Severity", {}).get("Label"),
                    "title": mask(f.get("Title")),
                    "resource_type": res.get("Type"),
                    "resource_hint": mask(res.get("Id", ""))[-80:],
                    "region": f.get("Region"),
                    "remediation_url": f.get("Remediation", {}).get("Recommendation", {}).get("Url"),
                })
        if seen >= max_findings:
            break
    return dict(tally), {k: v for k, v in failed_examples.items()}, seen


# ------------------------------------------------------------------ direct checks
def direct_checks(session):
    out = {}

    def rec(key, status, detail):
        out[f"DIRECT.{key}"] = {"status": status, "detail": detail}

    sts, iam = session.client("sts"), session.client("iam")
    account = sts.get_caller_identity()["Account"]

    try:
        summary = iam.get_account_summary()["SummaryMap"]
        rec("ROOT_MFA", "PASS" if summary.get("AccountMFAEnabled") == 1 else "FAIL",
            "Root MFA flag. Accounts using centralised root access management may have no root credentials; review manually.")
        rec("ROOT_KEYS", "PASS" if summary.get("AccountAccessKeysPresent", 0) == 0 else "FAIL",
            "Root access keys present" if summary.get("AccountAccessKeysPresent", 0) else "No root access keys")
    except ClientError as err:
        rec("ROOT_MFA", "NOT_EVALUATED", str(err))
        rec("ROOT_KEYS", "NOT_EVALUATED", str(err))

    try:
        cfg = session.client("s3control").get_public_access_block(AccountId=account)["PublicAccessBlockConfiguration"]
        ok = all(cfg.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        rec("S3_ACCOUNT_BPA", "PASS" if ok else "FAIL", "Account-level Block Public Access settings")
    except ClientError as err:
        code = err.response["Error"]["Code"]
        rec("S3_ACCOUNT_BPA", "FAIL" if code == "NoSuchPublicAccessBlockConfiguration" else "NOT_EVALUATED",
            f"{code}")

    trail_bucket = None
    try:
        ct = session.client("cloudtrail")
        good = False
        for t in ct.describe_trails(includeShadowTrails=True).get("trailList", []):
            if t.get("IsMultiRegionTrail") and t.get("LogFileValidationEnabled"):
                status = ct.get_trail_status(Name=t["TrailARN"])
                if status.get("IsLogging"):
                    good = True
                    trail_bucket = trail_bucket or t.get("S3BucketName")
        rec("TRAIL", "PASS" if good else "FAIL", "Multi-region trail with log file validation and logging on")
    except ClientError as err:
        rec("TRAIL", "NOT_EVALUATED", err.response["Error"]["Code"])

    if trail_bucket:
        try:
            rules = session.client("s3").get_bucket_lifecycle_configuration(Bucket=trail_bucket).get("Rules", [])
            short = [r.get("ID", "unnamed") for r in rules if r.get("Status") == "Enabled"
                     and 0 < r.get("Expiration", {}).get("Days", 0) < MIN_RETENTION_DAYS]
            rec("LOG_RETENTION", "FAIL" if short else "PASS",
                f"Rules expiring objects before {MIN_RETENTION_DAYS} days: {short}" if short
                else "No expiry shorter than the minimum; check Object Lock and replication separately")
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "NoSuchLifecycleConfiguration":
                rec("LOG_RETENTION", "PASS", "No lifecycle expiry configured on the trail bucket")
            else:
                rec("LOG_RETENTION", "NOT_EVALUATED", code)
    else:
        rec("LOG_RETENTION", "NOT_EVALUATED", "No qualifying trail bucket found")

    try:
        plans = session.client("backup").list_backup_plans(MaxResults=1).get("BackupPlansList", [])
        rec("BACKUP_PLAN", "PASS" if plans else "FAIL", "At least one AWS Backup plan exists" if plans
            else "No AWS Backup plans in this account and region")
    except ClientError as err:
        rec("BACKUP_PLAN", "NOT_EVALUATED", err.response["Error"]["Code"])
    return out


# ------------------------------------------------------------------ scoring
def control_status(cid, tally, direct):
    if cid.startswith("DIRECT."):
        return direct.get(cid, {}).get("status", "NOT_EVALUATED")
    t = tally.get(cid)
    if not t or (t["PASSED"] + t["FAILED"]) == 0:
        return "NOT_EVALUATED"
    return "FAIL" if t["FAILED"] > 0 else "PASS"


def score(control_map, tally, direct):
    result = {}
    for clause, controls in control_map.items():
        statuses = {cid: control_status(cid, tally, direct) for cid in controls}
        evaluated = [s for s in statuses.values() if s in ("PASS", "FAIL")]
        passed = sum(1 for s in evaluated if s == "PASS")
        total = len(controls)
        if total == 0:
            rating, pct, coverage = "MANUAL_EVIDENCE_REQUIRED", None, None
        else:
            coverage = round(len(evaluated) / total, 2)
            pct = round(100 * passed / len(evaluated), 1) if evaluated else None
            if coverage < 0.6 or pct is None:
                rating = "INSUFFICIENT_COVERAGE"
            elif pct >= 90:
                rating = "GREEN"
            elif pct >= 70:
                rating = "AMBER"
            else:
                rating = "RED"
        result[clause] = {"description": CLAUSES.get(clause), "rating": rating, "pass_percent": pct,
                          "coverage": coverage, "controls": statuses}
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", default="evidence_bundle")
    ap.add_argument("--map", default=os.environ.get("CONTROL_MAP_FILE"))
    ap.add_argument("--max-findings", type=int, default=20000)
    ap.add_argument("--upload", action="store_true")
    args = ap.parse_args()

    if args.upload and not os.environ.get("EVIDENCE_BUCKET"):
        print("EVIDENCE_BUCKET must be set with --upload", file=sys.stderr)
        return 2

    control_map = DEFAULT_MAP
    if args.map:
        try:
            with open(args.map, encoding="utf-8") as fh:
                control_map = json.load(fh)
        except (OSError, json.JSONDecodeError) as err:
            print(f"Cannot read control map: {err}", file=sys.stderr)
            return 2

    session = boto3.session.Session()
    try:
        sh = session.client("securityhub")
        catalogue = known_control_ids(sh)
        map_problems = validate_map(control_map, catalogue)
        tally, failed_examples, seen = collect_findings(sh, args.max_findings)
        direct = direct_checks(session)
        identity = session.client("sts").get_caller_identity()
    except (ClientError, BotoCoreError) as err:
        print(f"AWS error: {err}", file=sys.stderr)
        return 3

    results = score(control_map, tally, direct)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(args.out_dir, exist_ok=True)

    files = {
        "scorecard.json": {
            "generated_at": now.isoformat(), "tool_version": TOOL_VERSION,
            "region": session.region_name, "account": mask(identity["Account"]),
            "findings_examined": seen,
            "disclaimer": "Indicator only. Not a determination of compliance. Verify Rule 6 text and clause lettering.",
            "clauses": results,
        },
        "direct_checks.json": direct,
        "failed_findings.json": [e for v in failed_examples.values() for e in v],
        "control_map_validation.json": {"problems": map_problems, "catalogue_size": len(catalogue)},
    }
    for name, payload in files.items():
        with open(os.path.join(args.out_dir, name), "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)

    manifest = {name: sha256_file(os.path.join(args.out_dir, name)) for name in files}
    with open(os.path.join(args.out_dir, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump({"generated_at": now.isoformat(), "sha256": manifest}, fh, indent=2)

    zip_path = os.path.join(args.out_dir, f"safeguards-evidence-{stamp}.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in list(files) + ["manifest.json"]:
            zf.write(os.path.join(args.out_dir, name), arcname=name)

    if args.upload:
        try:
            extra = {"ServerSideEncryption": "aws:kms"}
            if os.environ.get("EVIDENCE_KMS_KEY_ID"):
                extra["SSEKMSKeyId"] = os.environ["EVIDENCE_KMS_KEY_ID"]
            with open(zip_path, "rb") as fh:
                session.client("s3").put_object(
                    Bucket=os.environ["EVIDENCE_BUCKET"],
                    Key=f"safeguard-evidence/{stamp}/{os.path.basename(zip_path)}",
                    Body=fh, **extra)
        except (ClientError, BotoCoreError, OSError) as err:
            print(f"Upload failed: {err}", file=sys.stderr)
            return 3

    for clause, r in results.items():
        print(f"{clause:9} {r['rating']:26} pass={r['pass_percent']} coverage={r['coverage']}")
    if map_problems:
        print(f"WARNING: {len(map_problems)} control-map problem(s); see control_map_validation.json")
    print(f"Bundle: {zip_path}")
    gaps = map_problems or any(r["rating"] in ("AMBER", "RED", "INSUFFICIENT_COVERAGE") for r in results.values())
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
