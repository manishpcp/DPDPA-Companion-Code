#!/usr/bin/env python3
"""DPDPA residency scanner.

Finds cross-Region replicas, resources outside approved Regions, and endpoints
that point outside India. Read-only. Writes JSON and CSV reports.

Environment variables (no values are hardcoded):
  AWS_REGION               base Region for API calls (default ap-south-1)
  APPROVED_REGIONS         comma-separated approved Regions (default ap-south-1,ap-south-2)
  SCAN_REGIONS             'all' (default) or a comma-separated list
  ALLOWED_HOST_SUFFIXES    comma-separated vendor domain suffixes already in the register
  BEDROCK_INFERENCE_PROFILE_ID  optional; profile or model ID you intend to use
  OUTPUT_DIR               report directory (default current directory)

Exit codes: 0 no HIGH findings, 2 HIGH findings present, 1 fatal error.
"""
import csv
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

APPROVED = {r.strip() for r in os.environ.get("APPROVED_REGIONS", "ap-south-1,ap-south-2").split(",") if r.strip()}
BASE_REGION = os.environ.get("AWS_REGION", "ap-south-1")
SCAN_REGIONS_ENV = os.environ.get("SCAN_REGIONS", "all").strip()
ALLOWED_SUFFIXES = tuple(s.strip().lower() for s in os.environ.get("ALLOWED_HOST_SUFFIXES", "").split(",") if s.strip())
BEDROCK_PROFILE = os.environ.get("BEDROCK_INFERENCE_PROFILE_ID", "").strip()
OUTPUT_DIR = os.environ.get("OUTPUT_DIR", ".")

CFG = Config(retries={"max_attempts": 8, "mode": "adaptive"}, user_agent_extra="dpdpa-residency-scan")
AWS_HOST_RE = re.compile(r"\b((?:us|eu|ap|sa|ca|me|af|il|mx)(?:-[a-z]+)+-\d)\.amazonaws\.com", re.I)
URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>]+", re.I)

FINDINGS = []
_SEEN = set()


def add(severity, service, region, resource, issue, detail=""):
    key = (severity, service, resource, issue, detail)
    if key in _SEEN:
        return
    _SEEN.add(key)
    FINDINGS.append({"severity": severity, "service": service, "region": region,
                     "resource": resource, "issue": issue, "detail": detail})


def gap(service, region, err):
    """Record a scan gap so that 'no findings' is never mistaken for 'checked'."""
    code = err.response["Error"]["Code"] if isinstance(err, ClientError) else type(err).__name__
    add("INFO", service, region, "-", "scan gap", f"{code}: could not complete this check")


def arn_region(arn):
    parts = arn.split(":") if isinstance(arn, str) and arn.startswith("arn:") else []
    return parts[3] if len(parts) > 3 else ""


def judge_region(region, service, resource, home, issue):
    if not region:
        add("MEDIUM", service, home, resource, issue, "destination Region could not be determined")
    elif region not in APPROVED:
        add("HIGH", service, home, resource, issue, f"destination Region {region} is not approved")


def bucket_region(s3, name):
    try:
        loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
    except ClientError:
        return None
    if not loc:
        return "us-east-1"
    return "eu-west-1" if loc == "EU" else loc


def scan_s3(session):
    s3 = session.client("s3", region_name=BASE_REGION, config=CFG)
    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except (ClientError, BotoCoreError) as e:
        gap("s3", BASE_REGION, e)
        return
    for b in buckets:
        name = b["Name"]
        home = bucket_region(s3, name)
        if home and home not in APPROVED:
            add("HIGH", "s3", home, name, "bucket outside approved Regions", f"bucket Region {home}")
        try:
            rules = s3.get_bucket_replication(Bucket=name)["ReplicationConfiguration"].get("Rules", [])
        except ClientError as e:
            if e.response["Error"]["Code"] != "ReplicationConfigurationNotFoundError":
                gap("s3", home or BASE_REGION, e)
            continue
        for rule in rules:
            if rule.get("Status") != "Enabled":
                continue
            dest = rule.get("Destination", {})
            dname = dest.get("Bucket", "").split(":::")[-1]
            judge_region(bucket_region(s3, dname) if dname else None, "s3", f"{name} -> {dname}",
                         home or BASE_REGION, "replication destination")
            kms_arn = dest.get("EncryptionConfiguration", {}).get("ReplicaKmsKeyID", "")
            if kms_arn.startswith("arn:") and arn_region(kms_arn) not in APPROVED:
                add("HIGH", "s3", home or BASE_REGION, f"{name} -> {dname}", "replica KMS key outside approved Regions", arn_region(kms_arn))


def scan_footprint(session, region):
    """Any compute or data service resources at all in a non-approved Region."""
    checks = [("ec2", "describe_instances", "Reservations"), ("rds", "describe_db_instances", "DBInstances"),
              ("dynamodb", "list_tables", "TableNames"), ("redshift", "describe_clusters", "Clusters"),
              ("lambda", "list_functions", "Functions")]
    for svc, op, key in checks:
        try:
            client = session.client(svc, region_name=region, config=CFG)
            count = sum(len(page.get(key, [])) for page in client.get_paginator(op).paginate())
        except (ClientError, BotoCoreError) as e:
            gap(svc, region, e)
            continue
        if count:
            add("HIGH", svc, region, f"{count} resource(s)", "resources in non-approved Region", f"{svc} in {region}")


def scan_rds(session, region):
    rds = session.client("rds", region_name=region, config=CFG)
    try:
        for page in rds.get_paginator("describe_db_instances").paginate():
            for db in page.get("DBInstances", []):
                src = db.get("ReadReplicaSourceDBInstanceIdentifier", "")
                if src.startswith("arn:") and arn_region(src) not in APPROVED:
                    add("HIGH", "rds", region, db["DBInstanceIdentifier"], "read replica sourced outside approved Regions", arn_region(src))
        for gc in rds.describe_global_clusters().get("GlobalClusters", []):
            for m in gc.get("GlobalClusterMembers", []):
                judge_region(arn_region(m.get("DBClusterArn", "")), "rds", gc["GlobalClusterIdentifier"], region, "Aurora global cluster member")
    except (ClientError, BotoCoreError) as e:
        gap("rds", region, e)


def scan_dynamodb(session, region):
    ddb = session.client("dynamodb", region_name=region, config=CFG)
    try:
        for page in ddb.get_paginator("list_tables").paginate():
            for t in page.get("TableNames", []):
                for rep in ddb.describe_table(TableName=t)["Table"].get("Replicas", []):
                    judge_region(rep.get("RegionName"), "dynamodb", t, region, "global table replica")
    except (ClientError, BotoCoreError) as e:
        gap("dynamodb", region, e)


def scan_kms(session, region):
    kms = session.client("kms", region_name=region, config=CFG)
    try:
        for page in kms.get_paginator("list_keys").paginate():
            for k in page.get("Keys", []):
                meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
                if meta.get("KeyManager") != "CUSTOMER" or not meta.get("MultiRegion"):
                    continue
                cfg = meta.get("MultiRegionConfiguration", {})
                regions = {cfg.get("PrimaryKey", {}).get("Region")} | {r.get("Region") for r in cfg.get("ReplicaKeys", [])}
                add("MEDIUM", "kms", region, meta["KeyId"], "multi-Region key in use", ",".join(sorted(r for r in regions if r)))
                for r in regions:
                    judge_region(r, "kms", meta["KeyId"], region, "multi-Region key replica")
    except (ClientError, BotoCoreError) as e:
        gap("kms", region, e)


def scan_secrets(session, region):
    sm = session.client("secretsmanager", region_name=region, config=CFG)
    try:
        for page in sm.get_paginator("list_secrets").paginate():
            for s in page.get("SecretList", []):
                for rep in sm.describe_secret(SecretId=s["ARN"]).get("ReplicationStatus", []):
                    judge_region(rep.get("Region"), "secretsmanager", s["Name"], region, "secret replica")
    except (ClientError, BotoCoreError) as e:
        gap("secretsmanager", region, e)


def scan_ecr_backup(session, region):
    try:
        ecr = session.client("ecr", region_name=region, config=CFG)
        rules = ecr.describe_registry().get("replicationConfiguration", {}).get("rules", [])
        for r in rules:
            for d in r.get("destinations", []):
                judge_region(d.get("region"), "ecr", "registry", region, "image replication destination")
    except (ClientError, BotoCoreError) as e:
        gap("ecr", region, e)
    try:
        bk = session.client("backup", region_name=region, config=CFG)
        for page in bk.get_paginator("list_backup_plans").paginate():
            for p in page.get("BackupPlansList", []):
                plan = bk.get_backup_plan(BackupPlanId=p["BackupPlanId"])["BackupPlan"]
                for rule in plan.get("Rules", []):
                    for ca in rule.get("CopyActions", []):
                        judge_region(arn_region(ca.get("DestinationBackupVaultArn", "")), "backup",
                                     f"{plan['BackupPlanName']}/{rule['RuleName']}", region, "backup copy destination")
    except (ClientError, BotoCoreError) as e:
        gap("backup", region, e)


def classify_url(url, service, region, resource, where):
    """Record only the host, never the full URL or any value that may hold secrets."""
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return
    m = AWS_HOST_RE.search(host)
    if m and m.group(1).lower() not in APPROVED:
        add("HIGH", service, region, resource, f"{where} points to AWS endpoint outside approved Regions", host)
    elif host.endswith(".amazonaws.com") or (ALLOWED_SUFFIXES and host.endswith(ALLOWED_SUFFIXES)):
        return
    else:
        add("LOW", service, region, resource, f"{where} calls an external host: add to transfer register if not listed", host)


def scan_endpoints(session, region):
    try:
        lam = session.client("lambda", region_name=region, config=CFG)
        for page in lam.get_paginator("list_functions").paginate():
            for fn in page.get("Functions", []):
                for val in (fn.get("Environment", {}).get("Variables", {}) or {}).values():
                    for url in URL_RE.findall(val or ""):
                        classify_url(url, "lambda", region, fn["FunctionName"], "environment variable")
                    m = AWS_HOST_RE.search(val or "")
                    if m and m.group(1).lower() not in APPROVED:
                        add("HIGH", "lambda", region, fn["FunctionName"], "environment variable references AWS endpoint outside approved Regions", m.group(0))
    except (ClientError, BotoCoreError) as e:
        gap("lambda", region, e)
    try:
        sns = session.client("sns", region_name=region, config=CFG)
        for page in sns.get_paginator("list_subscriptions").paginate():
            for sub in page.get("Subscriptions", []):
                if sub.get("Protocol") in ("http", "https"):
                    classify_url(sub["Endpoint"], "sns", region, sub["TopicArn"].split(":")[-1], "subscription")
    except (ClientError, BotoCoreError) as e:
        gap("sns", region, e)
    try:
        ev = session.client("events", region_name=region, config=CFG)
        token = None
        while True:
            resp = ev.list_api_destinations(**({"NextToken": token} if token else {}))
            for d in resp.get("ApiDestinations", []):
                classify_url(d.get("InvocationEndpoint", ""), "events", region, d["Name"], "API destination")
            token = resp.get("NextToken")
            if not token:
                break
    except (ClientError, BotoCoreError) as e:
        gap("events", region, e)


def scan_bedrock(session):
    br = session.client("bedrock", region_name=BASE_REGION, config=CFG)

    def regions_of(models):
        return sorted({arn_region(m.get("modelArn", "")) for m in models if m.get("modelArn")} - {""})

    if BEDROCK_PROFILE:
        try:
            prof = br.get_inference_profile(inferenceProfileIdentifier=BEDROCK_PROFILE)
            outside = [r for r in regions_of(prof.get("models", [])) if r not in APPROVED]
            if outside:
                add("HIGH", "bedrock", BASE_REGION, BEDROCK_PROFILE, "configured inference profile may route outside approved Regions", ",".join(outside))
            else:
                add("INFO", "bedrock", BASE_REGION, BEDROCK_PROFILE, "configured inference profile routes within approved Regions", "verify with AWS documentation")
        except ClientError as e:
            add("INFO", "bedrock", BASE_REGION, BEDROCK_PROFILE, "not resolvable as an inference profile",
                f"{e.response['Error']['Code']}: if this is an in-Region model ID, confirm in-Region on-demand availability")
        except BotoCoreError as e:
            gap("bedrock", BASE_REGION, e)
    token = None
    try:
        while True:
            kwargs = {"typeEquals": "SYSTEM_DEFINED"}
            if token:
                kwargs["nextToken"] = token
            resp = br.list_inference_profiles(**kwargs)
            for p in resp.get("inferenceProfileSummaries", []):
                outside = [r for r in regions_of(p.get("models", [])) if r not in APPROVED]
                if outside:
                    add("INFO", "bedrock", BASE_REGION, p["inferenceProfileId"], "system profile can route outside approved Regions: avoid for personal data", ",".join(outside))
            token = resp.get("nextToken")
            if not token:
                break
    except (ClientError, BotoCoreError) as e:
        gap("bedrock", BASE_REGION, e)


def main():
    session = boto3.Session(region_name=BASE_REGION)
    try:
        sts = session.client("sts", config=CFG)
        account = sts.get_caller_identity()["Account"]
        if SCAN_REGIONS_ENV.lower() == "all":
            ec2 = session.client("ec2", region_name=BASE_REGION, config=CFG)
            regions = sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
        else:
            regions = [r.strip() for r in SCAN_REGIONS_ENV.split(",") if r.strip()]
    except (ClientError, BotoCoreError) as e:
        print(f"Fatal: cannot identify caller or list Regions: {e}", file=sys.stderr)
        return 1

    scan_s3(session)
    scan_bedrock(session)
    for region in regions:
        print(f"Scanning {region} ...", file=sys.stderr)
        if region not in APPROVED:
            scan_footprint(session, region)
        for fn in (scan_rds, scan_dynamodb, scan_kms, scan_secrets, scan_ecr_backup, scan_endpoints):
            fn(session, region)

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    FINDINGS.sort(key=lambda f: (order[f["severity"]], f["service"], f["resource"]))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    jpath = os.path.join(OUTPUT_DIR, f"residency-scan-{stamp}.json")
    cpath = os.path.join(OUTPUT_DIR, f"residency-scan-{stamp}.csv")
    with open(jpath, "w", encoding="utf-8") as fh:
        json.dump({"generated_utc": stamp, "account": account, "approved_regions": sorted(APPROVED),
                   "scanned_regions": regions, "findings": FINDINGS}, fh, indent=2)
    with open(cpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["severity", "service", "region", "resource", "issue", "detail"])
        w.writeheader()
        w.writerows(FINDINGS)

    counts = {s: sum(1 for f in FINDINGS if f["severity"] == s) for s in order}
    print(json.dumps({"reports": [jpath, cpath], "counts": counts}, indent=2))
    return 2 if counts["HIGH"] else 0


if __name__ == "__main__":
    sys.exit(main())
