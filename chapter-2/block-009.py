#!/usr/bin/env python3
"""
Export a role-tagged inventory of AWS resources to CSV.

Environment variables
---------------------
AWS_REGIONS         Comma-separated regions to scan (default: ap-south-1,ap-south-2)
OUTPUT_PATH         CSV output path (default: dpdpa_role_inventory.csv)
ASSUME_ROLE_ARN     Optional role to assume (cross-account scanning)
EXTERNAL_ID         Optional external ID for the assumed role
REQUIRED_TAGS       Comma-separated required tag keys
                    (default: dp_role,dp_purpose,dp_data_class,dp_owner)
ALLOWED_ROLES       Comma-separated allowed dp_role values
                    (default: fiduciary,joint_fiduciary,processor,not_in_scope)

Limitation
----------
The Resource Groups Tagging API returns resources that have, or previously had,
tags. Resources that were never tagged may be absent. Pair this report with an
AWS Config advanced query for completeness.
"""

from __future__ import annotations

import csv
import logging
import os
import sys
from collections import Counter
from typing import Dict, Iterator, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("dpdpa-inventory")

BOTO_CONFIG = Config(retries={"max_attempts": 8, "mode": "adaptive"})


def env_list(name: str, default: str) -> List[str]:
    return [v.strip() for v in os.environ.get(name, default).split(",") if v.strip()]


def build_session() -> boto3.session.Session:
    """Create a session, optionally assuming a role for cross-account scanning."""
    base = boto3.session.Session()
    role_arn = os.environ.get("ASSUME_ROLE_ARN")
    if not role_arn:
        return base

    sts = base.client("sts", config=BOTO_CONFIG)
    params = {"RoleArn": role_arn, "RoleSessionName": "dpdpa-inventory"}
    external_id = os.environ.get("EXTERNAL_ID")
    if external_id:
        params["ExternalId"] = external_id
    creds = sts.assume_role(**params)["Credentials"]
    return boto3.session.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def iter_resources(session: boto3.session.Session, region: str) -> Iterator[dict]:
    client = session.client("resourcegroupstaggingapi", region_name=region, config=BOTO_CONFIG)
    paginator = client.get_paginator("get_resources")
    for page in paginator.paginate(ResourcesPerPage=100):
        for item in page.get("ResourceTagMappingList", []):
            yield item


def parse_arn(arn: str) -> Dict[str, str]:
    # arn:partition:service:region:account:resource
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return {"service": "unknown", "region": "", "account": "", "resource": arn}
    return {
        "service": parts[2],
        "region": parts[3],
        "account": parts[4],
        "resource": parts[5],
    }


def assess(tags: Dict[str, str], required: List[str], allowed_roles: List[str]) -> str:
    problems: List[str] = []
    missing = [k for k in required if not tags.get(k)]
    if missing:
        problems.append("missing: " + "|".join(missing))
    role = tags.get("dp_role")
    if role and role not in allowed_roles:
        problems.append(f"invalid dp_role: {role}")
    return "; ".join(problems) if problems else "compliant"


def main() -> int:
    regions = env_list("AWS_REGIONS", "ap-south-1,ap-south-2")
    required = env_list("REQUIRED_TAGS", "dp_role,dp_purpose,dp_data_class,dp_owner")
    allowed_roles = env_list(
        "ALLOWED_ROLES", "fiduciary,joint_fiduciary,processor,not_in_scope"
    )
    output_path = os.environ.get("OUTPUT_PATH", "dpdpa_role_inventory.csv")

    try:
        session = build_session()
    except NoCredentialsError:
        log.error("No AWS credentials found. Configure SSO, a profile or environment variables.")
        return 2
    except (ClientError, BotoCoreError) as exc:
        log.error("Could not create session or assume role: %s", exc)
        return 2

    fieldnames = [
        "arn", "account", "region", "service", "resource",
        "dp_role", "dp_purpose", "dp_data_class", "dp_principal",
        "dp_owner", "dp_activity", "status",
    ]
    status_counts: Counter = Counter()
    rows_written = 0
    failed_regions: List[str] = []

    try:
        with open(output_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()

            for region in regions:
                log.info("Scanning %s", region)
                try:
                    for item in iter_resources(session, region):
                        arn = item["ResourceARN"]
                        tags = {t["Key"]: t["Value"] for t in item.get("Tags", [])}
                        meta = parse_arn(arn)
                        status = assess(tags, required, allowed_roles)
                        status_counts["compliant" if status == "compliant" else "non_compliant"] += 1
                        writer.writerow({
                            "arn": arn,
                            "account": meta["account"],
                            "region": meta["region"] or region,
                            "service": meta["service"],
                            "resource": meta["resource"],
                            "dp_role": tags.get("dp_role", ""),
                            "dp_purpose": tags.get("dp_purpose", ""),
                            "dp_data_class": tags.get("dp_data_class", ""),
                            "dp_principal": tags.get("dp_principal", ""),
                            "dp_owner": tags.get("dp_owner", ""),
                            "dp_activity": tags.get("dp_activity", ""),
                            "status": status,
                        })
                        rows_written += 1
                except EndpointConnectionError as exc:
                    log.error("Cannot reach endpoint for %s: %s", region, exc)
                    failed_regions.append(region)
                except ClientError as exc:
                    code = exc.response.get("Error", {}).get("Code", "Unknown")
                    log.error("AWS error in %s (%s): %s", region, code, exc)
                    failed_regions.append(region)
    except OSError as exc:
        log.error("Cannot write %s: %s", output_path, exc)
        return 3

    log.info("Wrote %d rows to %s", rows_written, output_path)
    log.info("Summary: %s", dict(status_counts))
    if failed_regions:
        log.warning("Regions with errors: %s", ", ".join(failed_regions))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
