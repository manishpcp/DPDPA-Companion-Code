#!/usr/bin/env python3
"""
kk_env_check.py - read-only readiness check for the KiranaKart DPDPA programme.

Environment variables:
  AWS_REGION            required, e.g. ap-south-1
  KK_ENVIRONMENT        optional label (default: sandbox)
  KK_ALLOWED_REGIONS    optional, comma-separated (default: ap-south-1,ap-south-2)
  KK_BEDROCK_MODEL_ID   optional; only checked for presence, never printed in full

Exit codes: 0 = no FAIL, 1 = at least one FAIL (or WARN with --strict), 2 = setup error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable, List

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"
BOTO_CFG = Config(
    retries={"max_attempts": 5, "mode": "standard"},
    connect_timeout=5,
    read_timeout=15,
)


@dataclass
class Result:
    check: str
    status: str
    detail: str


class Ctx:
    def __init__(self, region: str, allowed_regions: List[str], environment: str):
        self.region = region
        self.allowed_regions = allowed_regions
        self.environment = environment
        self.session = boto3.session.Session(region_name=region)
        self.account_id = ""

    def client(self, name: str):
        return self.session.client(name, config=BOTO_CFG)


def mask(value: str) -> str:
    """Show only the last four characters."""
    return "*" * max(len(value) - 4, 0) + value[-4:]


def check_identity(ctx: Ctx) -> List[Result]:
    ident = ctx.client("sts").get_caller_identity()
    ctx.account_id = ident["Account"]
    principal_kind = ident["Arn"].split(":")[5].split("/")[0]
    return [Result("identity", PASS, f"account {mask(ctx.account_id)}, principal type '{principal_kind}'")]


def check_region(ctx: Ctx) -> List[Result]:
    if ctx.region in ctx.allowed_regions:
        return [Result("region", PASS, f"{ctx.region} is in the permitted list")]
    return [Result("region", FAIL, f"{ctx.region} is not in {ctx.allowed_regions}")]


def check_cloudtrail(ctx: Ctx) -> List[Result]:
    ct = ctx.client("cloudtrail")
    trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    if not trails:
        return [Result("cloudtrail", FAIL, "no trails visible")]
    good = []
    for trail in trails:
        if trail.get("IsMultiRegionTrail") and trail.get("LogFileValidationEnabled"):
            try:
                status = ct.get_trail_status(Name=trail["TrailARN"])
                if status.get("IsLogging"):
                    good.append(trail["Name"])
            except ClientError:
                # Organisation or cross-account trails may not be queryable here.
                continue
    if good:
        return [Result("cloudtrail", PASS, f"{len(good)} multi-region trail(s) logging with validation")]
    return [Result("cloudtrail", WARN, "no multi-region, validated, actively logging trail confirmed")]


def check_config(ctx: Ctx) -> List[Result]:
    cfg = ctx.client("config")
    recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
    if not recorders:
        return [Result("config", WARN, "no configuration recorder in this region")]
    statuses = cfg.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
    recording = [s for s in statuses if s.get("recording")]
    if recording:
        return [Result("config", PASS, f"{len(recording)} recorder(s) recording")]
    return [Result("config", WARN, "recorder exists but is not recording")]


def check_securityhub(ctx: Ctx) -> List[Result]:
    try:
        ctx.client("securityhub").describe_hub()
        return [Result("securityhub", PASS, "hub enabled")]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("InvalidAccessException", "ResourceNotFoundException"):
            return [Result("securityhub", WARN, "Security Hub not enabled in this region")]
        raise


def check_macie(ctx: Ctx) -> List[Result]:
    try:
        resp = ctx.client("macie2").get_macie_session()
        status = resp.get("status", "UNKNOWN")
        if status == "ENABLED":
            return [Result("macie", PASS, "Macie session enabled")]
        return [Result("macie", WARN, f"Macie status {status}")]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in ("AccessDeniedException", "ResourceNotFoundException"):
            return [Result("macie", WARN, "Macie not enabled or access denied")]
        raise


def check_s3_public_access(ctx: Ctx) -> List[Result]:
    try:
        resp = ctx.client("s3control").get_public_access_block(AccountId=ctx.account_id)
        cfg = resp["PublicAccessBlockConfiguration"]
        if all(cfg.get(k) for k in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
        )):
            return [Result("s3_public_access_block", PASS, "all four account-level blocks enabled")]
        return [Result("s3_public_access_block", FAIL, "account-level block only partially enabled")]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return [Result("s3_public_access_block", FAIL, "no account-level public access block")]
        raise


def check_bedrock_env(ctx: Ctx) -> List[Result]:
    model_id = os.environ.get("KK_BEDROCK_MODEL_ID", "")
    if not model_id:
        return [Result("bedrock_model_env", SKIP, "KK_BEDROCK_MODEL_ID not set; AI-assisted steps will be skipped")]
    return [Result("bedrock_model_env", PASS, f"set (length {len(model_id)}); availability not validated here")]


CHECKS: List[Callable[[Ctx], List[Result]]] = [
    check_identity,
    check_region,
    check_cloudtrail,
    check_config,
    check_securityhub,
    check_macie,
    check_s3_public_access,
    check_bedrock_env,
]


def run_check(fn: Callable[[Ctx], List[Result]], ctx: Ctx) -> List[Result]:
    name = fn.__name__.replace("check_", "")
    try:
        return fn(ctx)
    except NoCredentialsError:
        raise
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return [Result(name, WARN, f"{err.get('Code', 'ClientError')}: insufficient permission or service state")]
    except BotoCoreError as exc:
        return [Result(name, WARN, f"{type(exc).__name__}: {exc}")]
    except Exception as exc:  # defensive: never let one check kill the run
        return [Result(name, WARN, f"unexpected {type(exc).__name__}: {exc}")]


def main() -> int:
    parser = argparse.ArgumentParser(description="KiranaKart read-only environment check")
    parser.add_argument("--json", dest="json_out", help="write JSON report to this path")
    parser.add_argument("--strict", action="store_true", help="treat WARN as failure")
    args = parser.parse_args()

    region = os.environ.get("AWS_REGION", "").strip()
    if not region:
        print("ERROR: AWS_REGION is not set.", file=sys.stderr)
        return 2
    allowed = [r.strip() for r in os.environ.get("KK_ALLOWED_REGIONS", "ap-south-1,ap-south-2").split(",") if r.strip()]
    ctx = Ctx(region, allowed, os.environ.get("KK_ENVIRONMENT", "sandbox"))

    results: List[Result] = []
    try:
        for fn in CHECKS:
            results.extend(run_check(fn, ctx))
            # Identity must succeed before dependent checks can run.
            if fn is check_identity and not ctx.account_id:
                print("ERROR: could not resolve caller identity.", file=sys.stderr)
                return 2
    except NoCredentialsError:
        print("ERROR: no AWS credentials found (use a profile, SSO or an assumed role).", file=sys.stderr)
        return 2

    width = max(len(r.check) for r in results)
    for r in results:
        print(f"[{r.status:<4}] {r.check:<{width}}  {r.detail}")

    if args.json_out:
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "environment": ctx.environment,
            "region": ctx.region,
            "account_suffix": mask(ctx.account_id)[-4:],
            "results": [asdict(r) for r in results],
        }
        try:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
            print(f"Report written to {args.json_out}")
        except OSError as exc:
            print(f"ERROR: could not write report: {exc}", file=sys.stderr)
            return 2

    failed = any(r.status == FAIL for r in results)
    warned = any(r.status == WARN for r in results)
    return 1 if failed or (args.strict and warned) else 0


if __name__ == "__main__":
    sys.exit(main())
