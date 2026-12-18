#!/usr/bin/env python3
"""
ropa_builder.py - merge Amazon Macie classification findings and AWS Glue Data Catalog
metadata (plus Lake Formation LF-Tags) into a DRAFT Record of Processing Activities CSV.

Environment variables (no hardcoded values):
  AWS_REGION            Region for API calls                         (default: ap-south-1)
  GLUE_DATABASES        Comma-separated Glue database names          (required)
  GLUE_CATALOG_ID       Catalog (account) ID if not the caller's     (optional)
  MACIE_LOOKBACK_DAYS   Findings updated within this window          (default: 90)
  ROPA_OUTPUT_CSV       Output path                                  (default: ropa_draft.csv)
  LOG_LEVEL             Python logging level                         (default: INFO)

Exit codes: 0 success, 2 configuration error, 3 AWS API error, 4 unexpected error.
"""
from __future__ import annotations

import csv
import logging
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("ropa_builder")

# ---------------------------------------------------------------------------
# Controlled mapping: detection type / custom identifier name -> (label, tier)
# Order matters: first match wins. Tier 1 = most critical (see Chapter 5, Section 2.5).
# ---------------------------------------------------------------------------
CLASS_RULES: List[Tuple[re.Pattern, str, int]] = [
    (re.compile(r"aadhaar", re.I), "Government ID - Aadhaar-like number", 1),
    (re.compile(r"voter|passport|driver", re.I), "Government ID - other", 1),
    (re.compile(r"credit_card|card_number", re.I), "Financial - payment card number", 1),
    (re.compile(r"credential|secret|private_key|api_key", re.I), "Authentication secret", 1),
    (re.compile(r"(^|[-_ ])pan($|[-_ ])", re.I), "Tax identifier - PAN", 2),
    (re.compile(r"upi|vpa", re.I), "Financial - UPI handle", 2),
    (re.compile(r"bank_account|bank-account", re.I), "Financial - bank account", 2),
    (re.compile(r"gps|coordinates|location", re.I), "Location", 2),
    (re.compile(r"mobile|phone", re.I), "Contact - phone", 3),
    (re.compile(r"email", re.I), "Contact - email", 3),
    (re.compile(r"address", re.I), "Contact - postal address", 3),
    (re.compile(r"name", re.I), "Identity - name", 3),
    (re.compile(r"date_of_birth|dob|birth", re.I), "Identity - date of birth", 3),
]
DEFAULT_CLASS = ("Other personal-data indicator (review)", 3)

COLUMN_HINTS = re.compile(
    r"phone|mobile|msisdn|email|aadhaar|aadhar|pan_|upi|vpa|dob|birth|address|"
    r"lat|lon|geo|device_id|advertising_id|ip_addr|name",
    re.I,
)
CHILD_HINTS = re.compile(r"dob|birth|age|child|minor|guardian|parent|school|grade", re.I)

# LF-Tag keys used to carry RoPA attributes (create these with Lake Formation)
TAG_PURPOSE, TAG_OWNER, TAG_RETENTION = "purpose", "owner", "retention"
TAG_RECIPIENTS, TAG_CROSS_BORDER, TAG_BASIS = "recipients", "cross_border", "lawful_basis"
UNASSIGNED = "UNASSIGNED - REVIEW"

CSV_FIELDS = [
    "ropa_id", "database", "table", "s3_location", "data_categories", "detected_types",
    "finding_count", "risk_tier", "column_hints", "children_flag", "purpose", "lawful_basis",
    "owner", "retention", "recipients", "cross_border", "status", "notes",
]


class ConfigError(Exception):
    """Raised for invalid or missing configuration."""


def classify(detection_name: str) -> Tuple[str, int]:
    for pattern, label, tier in CLASS_RULES:
        if pattern.search(detection_name):
            return label, tier
    return DEFAULT_CLASS


def safe_cell(value: object) -> str:
    """Neutralise spreadsheet formula injection from catalog-supplied text."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def parse_s3_location(location: Optional[str]) -> Tuple[Optional[str], str]:
    if not location or not location.startswith("s3://"):
        return None, ""
    rest = location[5:]
    bucket, _, prefix = rest.partition("/")
    return bucket, prefix


def make_clients(region: str):
    cfg = Config(retries={"max_attempts": 10, "mode": "adaptive"}, user_agent_extra="dpdpa-ropa-builder")
    session = boto3.session.Session(region_name=region)
    return (
        session.client("macie2", config=cfg),
        session.client("glue", config=cfg),
        session.client("lakeformation", config=cfg),
    )


# ---------------------------------------------------------------------------
# Macie evidence
# ---------------------------------------------------------------------------
def iter_finding_ids(macie, lookback_days: int) -> Iterator[str]:
    since_ms = int((datetime.now(timezone.utc) - timedelta(days=lookback_days)).timestamp() * 1000)
    criteria = {
        "criterion": {
            "category": {"eq": ["CLASSIFICATION"]},
            "archived": {"eq": ["false"]},
            "updatedAt": {"gte": since_ms},
        }
    }
    paginator = macie.get_paginator("list_findings")
    for page in paginator.paginate(findingCriteria=criteria):
        for fid in page.get("findingIds", []):
            yield fid


def chunks(items: List[str], size: int) -> Iterator[List[str]]:
    for i in range(0, len(items), size):
        yield items[i:i + size]


def detections(finding: dict) -> Iterator[Tuple[str, int]]:
    """Yield (type_or_name, count). Reads counts only; never reads 'occurrences'."""
    result = (finding.get("classificationDetails") or {}).get("result") or {}
    for sd in result.get("sensitiveData") or []:
        for det in sd.get("detections") or []:
            yield det.get("type", "UNKNOWN"), int(det.get("count", 0))
    custom = (result.get("customDataIdentifiers") or {}).get("detections") or []
    for det in custom:
        yield det.get("name", "CUSTOM"), int(det.get("count", 0))


def collect_macie_evidence(macie, lookback_days: int) -> Dict[str, List[Tuple[str, Counter]]]:
    """bucket -> list of (object_key, Counter(detection_name -> count))."""
    evidence: Dict[str, List[Tuple[str, Counter]]] = defaultdict(list)
    ids = list(iter_finding_ids(macie, lookback_days))
    LOG.info("Macie: %d classification findings in window", len(ids))
    for batch in chunks(ids, 50):  # GetFindings accepts up to 50 IDs
        resp = macie.get_findings(findingIds=batch)
        for finding in resp.get("findings", []):
            res = finding.get("resourcesAffected") or {}
            bucket = (res.get("s3Bucket") or {}).get("name")
            key = (res.get("s3Object") or {}).get("key", "")
            if not bucket:
                continue
            counts = Counter()
            for name, count in detections(finding):
                counts[name] += count
            if counts:
                evidence[bucket].append((key, counts))
    return evidence


# ---------------------------------------------------------------------------
# Glue + Lake Formation metadata
# ---------------------------------------------------------------------------
def iter_tables(glue, database: str, catalog_id: Optional[str]) -> Iterator[dict]:
    kwargs = {"DatabaseName": database}
    if catalog_id:
        kwargs["CatalogId"] = catalog_id
    for page in glue.get_paginator("get_tables").paginate(**kwargs):
        for table in page.get("TableList", []):
            yield table


def get_lf_tags(lf, database: str, table: str, catalog_id: Optional[str]) -> Dict[str, str]:
    kwargs = {"Resource": {"Table": {"DatabaseName": database, "Name": table}}, "ShowAssignedLFTags": True}
    if catalog_id:
        kwargs["Resource"]["Table"]["CatalogId"] = catalog_id
        kwargs["CatalogId"] = catalog_id
    try:
        resp = lf.get_resource_lf_tags(**kwargs)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        LOG.warning("LF-Tags unavailable for %s.%s (%s); continuing without tags", database, table, code)
        return {}
    tags = {}
    for tag in resp.get("LFTagsOnTable", []) or []:
        tags[tag["TagKey"]] = ",".join(tag.get("TagValues", []))
    return tags


def match_evidence(bucket: Optional[str], prefix: str, evidence) -> Counter:
    total: Counter = Counter()
    if not bucket:
        return total
    for key, counts in evidence.get(bucket, []):
        if not prefix or key == prefix or key.startswith(prefix.rstrip("/") + "/"):
            total.update(counts)
    return total


# ---------------------------------------------------------------------------
# Row assembly
# ---------------------------------------------------------------------------
def build_rows(glue, lf, databases: Iterable[str], catalog_id: Optional[str], evidence) -> List[dict]:
    rows: List[dict] = []
    for database in databases:
        for table in iter_tables(glue, database, catalog_id):
            name = table["Name"]
            sd = table.get("StorageDescriptor") or {}
            location = sd.get("Location")
            bucket, prefix = parse_s3_location(location)
            columns = [c["Name"] for c in (sd.get("Columns") or [])]

            detected = match_evidence(bucket, prefix, evidence)
            labels: Dict[str, int] = {}
            tier = 4
            for det_name, count in detected.items():
                label, t = classify(det_name)
                labels[label] = labels.get(label, 0) + count
                tier = min(tier, t)

            hints = sorted({c for c in columns if COLUMN_HINTS.search(c)})
            if not labels and hints:
                tier = min(tier, 3)  # schema suggests personal data even without content findings
            child_hint = any(CHILD_HINTS.search(c) for c in columns)

            tags = get_lf_tags(lf, database, name, catalog_id)
            notes = []
            if not tags:
                notes.append("No LF-Tags assigned")
            if not labels and not hints:
                notes.append("No indicators found; confirm table is genuinely non-personal")

            rows.append({
                "database": database,
                "table": name,
                "s3_location": location or "",
                "data_categories": "; ".join(sorted(labels)) or ("Schema hints only" if hints else "None detected"),
                "detected_types": "; ".join(f"{k}={v}" for k, v in sorted(detected.items())),
                "finding_count": sum(detected.values()),
                "risk_tier": tier,
                "column_hints": ", ".join(hints),
                "children_flag": "REVIEW" if child_hint else "No indicator",
                "purpose": tags.get(TAG_PURPOSE, UNASSIGNED),
                "lawful_basis": tags.get(TAG_BASIS, UNASSIGNED),
                "owner": tags.get(TAG_OWNER, UNASSIGNED),
                "retention": tags.get(TAG_RETENTION, UNASSIGNED),
                "recipients": tags.get(TAG_RECIPIENTS, UNASSIGNED),
                "cross_border": tags.get(TAG_CROSS_BORDER, UNASSIGNED),
                "status": "DRAFT",
                "notes": "; ".join(notes),
            })
    rows.sort(key=lambda r: (r["risk_tier"], r["database"], r["table"]))
    for i, row in enumerate(rows, start=1):
        row["ropa_id"] = f"ROPA-{i:04d}"
    return rows


def write_csv(path: str, rows: List[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: safe_cell(row.get(k, "")) for k in CSV_FIELDS})


def load_config() -> dict:
    databases = [d.strip() for d in os.environ.get("GLUE_DATABASES", "").split(",") if d.strip()]
    if not databases:
        raise ConfigError("GLUE_DATABASES is required (comma-separated Glue database names)")
    try:
        lookback = int(os.environ.get("MACIE_LOOKBACK_DAYS", "90"))
    except ValueError as exc:
        raise ConfigError("MACIE_LOOKBACK_DAYS must be an integer") from exc
    return {
        "region": os.environ.get("AWS_REGION", "ap-south-1"),
        "databases": databases,
        "catalog_id": os.environ.get("GLUE_CATALOG_ID") or None,
        "lookback": lookback,
        "output": os.environ.get("ROPA_OUTPUT_CSV", "ropa_draft.csv"),
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        cfg = load_config()
        macie, glue, lf = make_clients(cfg["region"])
        evidence = collect_macie_evidence(macie, cfg["lookback"])
        rows = build_rows(glue, lf, cfg["databases"], cfg["catalog_id"], evidence)
        write_csv(cfg["output"], rows)
        LOG.info("Wrote %d draft RoPA rows to %s", len(rows), cfg["output"])
        unassigned = sum(1 for r in rows if r["purpose"] == UNASSIGNED)
        LOG.info("%d rows still have no purpose tag; assign owners before review", unassigned)
        return 0
    except ConfigError as exc:
        LOG.error("Configuration error: %s", exc)
        return 2
    except (ClientError, BotoCoreError) as exc:
        LOG.error("AWS API error: %s", exc)
        return 3
    except Exception:  # noqa: BLE001 - last-resort handler so CI sees a clear failure
        LOG.exception("Unexpected failure")
        return 4


if __name__ == "__main__":
    sys.exit(main())
