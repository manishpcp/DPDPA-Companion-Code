#!/usr/bin/env python3
"""
orphan_brief.py - compare live resources (Resource Groups Tagging API) with RoPA store names and
emit a metadata-only brief for Prompt B. No ARNs, account IDs or tag values outside an allowlist.

Environment variables:
  AWS_REGION            Region to inventory                          (default: ap-south-1)
  ROPA_CSV              CSV with a 'store_id' column of mapped stores  (required)
  TAG_ALLOWLIST         Comma-separated tag keys to include            (default below)
  ORPHAN_BRIEF_JSON     Output path                                    (default: orphan_brief.json)

Exit codes: 0 success, 2 configuration error, 3 AWS error.
"""
from __future__ import annotations

import csv
import json
import logging
import os
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("orphan_brief")
RESOURCE_TYPES = ["s3", "dynamodb:table", "rds:db", "rds:cluster", "opensearch:domain"]
DEFAULT_ALLOW = "owner,purpose,data_class,retention_class,backup_class,environment"


def resource_name(arn: str) -> str:
    resource = arn.split(":", 5)[5]
    return resource.split("/")[-1] if "/" in resource else resource.split(":")[-1]


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    region = os.environ.get("AWS_REGION", "ap-south-1")
    ropa_csv = os.environ.get("ROPA_CSV", "").strip()
    out_path = os.environ.get("ORPHAN_BRIEF_JSON", "orphan_brief.json")
    allow = {k.strip() for k in os.environ.get("TAG_ALLOWLIST", DEFAULT_ALLOW).split(",") if k.strip()}
    if not ropa_csv:
        LOG.error("ROPA_CSV is required")
        return 2
    try:
        with open(ropa_csv, newline="", encoding="utf-8") as fh:
            mapped = {row["store_id"].strip().lower() for row in csv.DictReader(fh) if row.get("store_id")}
    except (OSError, KeyError) as exc:
        LOG.error("Cannot read RoPA CSV with a 'store_id' column: %s", exc)
        return 2

    try:
        client = boto3.client("resourcegroupstaggingapi", region_name=region,
                              config=Config(retries={"max_attempts": 10, "mode": "adaptive"}))
        items = []
        for page in client.get_paginator("get_resources").paginate(ResourceTypeFilters=RESOURCE_TYPES):
            for res in page.get("ResourceTagMappingList", []):
                arn = res["ResourceARN"]
                parts = arn.split(":", 5)
                tags = {t["Key"]: t["Value"] for t in res.get("Tags", []) if t["Key"] in allow}
                name = resource_name(arn)
                items.append({
                    "type": parts[2] if parts[2] != "dynamodb" else "dynamodb:table",
                    "name": name,
                    "region": region,
                    "tags": tags,
                    "in_ropa": name.lower() in mapped,
                })
    except (ClientError, BotoCoreError) as exc:
        LOG.error("AWS error: %s", exc)
        return 3

    # Keep only items worth the model's time: unmapped, or mapped but missing owner/purpose tags.
    brief = [i for i in items if (not i["in_ropa"]) or not ({"owner", "purpose"} <= set(i["tags"]))]
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(brief, fh, indent=2)
    LOG.info("Inventory %d resources; %d candidates written to %s", len(items), len(brief), out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
