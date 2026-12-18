#!/usr/bin/env python3
"""Vendor register, risk scoring and shadow-vendor detection for DPDPA processor oversight.

Commands
  score   Read a vendor CSV, compute inherent risk, control gaps, residual risk and tier,
          write an enriched CSV.
  shadow  Compare vendor names found in a billing/CUR export against the register.
  upload  Put a CSV into an encrypted S3 bucket (bucket and KMS key come from the environment).

Environment (only for `upload`)
  AWS_REGION                    e.g. ap-south-1
  VENDOR_REGISTER_BUCKET        destination bucket name
  VENDOR_REGISTER_KMS_KEY_ID    KMS key id or alias used for SSE-KMS
  VENDOR_REGISTER_PREFIX        optional key prefix (default: vendor-register/)
"""
from __future__ import annotations

import argparse
import csv
import logging
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path

LOG = logging.getLogger("vendor_register")

REQUIRED_COLUMNS = [
    "vendor_id", "name", "service", "business_owner", "processes_personal_data",
    "data_categories", "principals_estimate", "criticality", "cross_border",
    "subprocessors_count", "subprocessor_flowdown", "dpa_signed", "breach_notice_hours",
    "audit_right", "deletion_commitment", "certifications", "last_assessed",
]
OPTIONAL_COLUMNS = ["countries", "govt_access_clause", "access_method", "monthly_spend_inr"]
OUTPUT_COLUMNS = [
    "inherent_score", "gap_score", "residual_score", "tier", "review_cadence_months",
    "next_review_date", "flags",
]

# Illustrative weights: calibrate with your own risk appetite and document the change.
CATEGORY_WEIGHTS = {
    "kyc": 25, "biometric": 25, "children": 25, "health": 25, "financial": 20,
    "credentials": 20, "location": 12, "contact": 8, "device": 6, "order": 6,
}
CADENCE_MONTHS = {1: 6, 2: 12, 3: 24, 4: 36}
TRUTHY = {"y", "yes", "true", "1"}
FALSY = {"n", "no", "false", "0", ""}


class RowError(ValueError):
    """Raised when a register row cannot be parsed."""


@dataclass
class Vendor:
    row: dict
    vendor_id: str
    name: str
    processes_pd: bool
    categories: list[str]
    principals: int
    criticality: int
    cross_border: bool
    subprocessors: int
    flowdown: bool
    dpa_signed: bool
    breach_hours: int | None
    audit_right: bool
    deletion: bool
    certifications: list[str]
    last_assessed: date | None
    govt_clause: bool
    flags: list[str] = field(default_factory=list)


def to_bool(value: str, column: str) -> bool:
    v = (value or "").strip().lower()
    if v in TRUTHY:
        return True
    if v in FALSY:
        return False
    raise RowError(f"column '{column}' expects yes/no, got '{value}'")


def to_int(value: str, column: str, default: int | None = None) -> int | None:
    v = (value or "").strip().replace(",", "")
    if v == "":
        return default
    try:
        number = Decimal(v)
    except InvalidOperation as exc:
        raise RowError(f"column '{column}' expects a non-negative integer, got '{value}'") from exc
    if not number.is_finite() or number < 0 or number != number.to_integral_value():
        raise RowError(f"column '{column}' expects a non-negative integer, got '{value}'")
    return int(number)


def to_date(value: str, column: str) -> date | None:
    v = (value or "").strip()
    if not v:
        return None
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(v, fmt).date()
        except ValueError:
            continue
    raise RowError(f"column '{column}' expects YYYY-MM-DD, got '{value}'")


def split_list(value: str) -> list[str]:
    return [p.strip().lower() for p in re.split(r"[;|,]", value or "") if p.strip()]


def parse_vendor(row: dict) -> Vendor:
    vid = (row.get("vendor_id") or "").strip()
    name = (row.get("name") or "").strip()
    if not vid or not name:
        raise RowError("vendor_id and name are required")
    criticality = to_int(row.get("criticality"), "criticality", 3)
    if criticality is None or not 1 <= criticality <= 5:
        raise RowError("criticality must be between 1 and 5")
    return Vendor(
        row=row, vendor_id=vid, name=name,
        processes_pd=to_bool(row.get("processes_personal_data"), "processes_personal_data"),
        categories=split_list(row.get("data_categories")),
        principals=to_int(row.get("principals_estimate"), "principals_estimate", 0) or 0,
        criticality=criticality,
        cross_border=to_bool(row.get("cross_border"), "cross_border"),
        subprocessors=to_int(row.get("subprocessors_count"), "subprocessors_count", 0) or 0,
        flowdown=to_bool(row.get("subprocessor_flowdown"), "subprocessor_flowdown"),
        dpa_signed=to_bool(row.get("dpa_signed"), "dpa_signed"),
        breach_hours=to_int(row.get("breach_notice_hours"), "breach_notice_hours", None),
        audit_right=to_bool(row.get("audit_right"), "audit_right"),
        deletion=to_bool(row.get("deletion_commitment"), "deletion_commitment"),
        certifications=split_list(row.get("certifications")),
        last_assessed=to_date(row.get("last_assessed"), "last_assessed"),
        govt_clause=to_bool(row.get("govt_access_clause", ""), "govt_access_clause"),
    )


def inherent_score(v: Vendor) -> float:
    if not v.processes_pd:
        return 0.0
    weights = sorted((CATEGORY_WEIGHTS.get(c, 4) for c in v.categories), reverse=True)
    sensitivity = 0.0
    if weights:
        sensitivity = min(40.0, weights[0] + 0.25 * sum(weights[1:]))
    if v.principals >= 1_000_000:
        volume = 15
    elif v.principals >= 100_000:
        volume = 10
    elif v.principals >= 1_000:
        volume = 5
    else:
        volume = 0
    score = sensitivity + volume + v.criticality * 4
    score += 10 if v.cross_border else 0
    score += min(v.subprocessors, 10) * 1.5
    return min(100.0, round(score, 1))


def gap_score(v: Vendor) -> float:
    if not v.processes_pd:
        return 0.0
    gap = 0
    if not v.dpa_signed:
        gap += 30
        v.flags.append("no-signed-dpa")
    if v.breach_hours is None or v.breach_hours > 72:
        gap += 20
        v.flags.append("breach-notice-missing-or-over-72h")
    elif v.breach_hours > 24:
        gap += 10
        v.flags.append("breach-notice-over-24h")
    if not v.audit_right:
        gap += 10
        v.flags.append("no-audit-right")
    if not v.deletion:
        gap += 15
        v.flags.append("no-deletion-commitment")
    if v.subprocessors > 0 and not v.flowdown:
        gap += 10
        v.flags.append("subprocessor-flowdown-missing")
    if not v.certifications:
        gap += 5
        v.flags.append("no-independent-assurance")
    if v.cross_border and not v.govt_clause:
        gap += 5
        v.flags.append("no-government-access-clause")
    if v.last_assessed is None or (date.today() - v.last_assessed) > timedelta(days=365):
        gap += 5
        v.flags.append("assessment-stale")
    return float(min(100, gap))


def assign_tier(v: Vendor, residual: float) -> int:
    if not v.processes_pd:
        return 4
    tier = 1 if residual >= 50 else 2 if residual >= 30 else 3 if residual >= 15 else 4
    if not v.dpa_signed:
        tier = min(tier, 2)  # an unsigned DPA never sits below Tier 2
    if v.criticality >= 4:
        tier = min(tier, 2)  # business-critical processors never sit below Tier 2
    return tier


def add_months(d: date, months: int) -> date:
    y, m = divmod(d.month - 1 + months, 12)
    year, month = d.year + y, m + 1
    day = min(d.day, [31, 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28,
                      31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1])
    return date(year, month, day)


def score_rows(rows: list[dict]) -> tuple[list[dict], list[str]]:
    out, errors = [], []
    for idx, row in enumerate(rows, start=2):  # header is line 1
        try:
            v = parse_vendor(row)
        except RowError as exc:
            errors.append(f"line {idx}: {exc}")
            continue
        inherent, gap = inherent_score(v), gap_score(v)
        residual = round(inherent * (0.4 + 0.6 * gap / 100.0), 1)
        tier = assign_tier(v, residual)
        cadence = CADENCE_MONTHS[tier]
        base = v.last_assessed or date.today()
        enriched = dict(row)
        enriched.update({
            "inherent_score": inherent, "gap_score": gap, "residual_score": residual,
            "tier": tier, "review_cadence_months": cadence,
            "next_review_date": add_months(base, cadence).isoformat(),
            "flags": ";".join(v.flags),
        })
        out.append(enriched)
    return out, errors


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise SystemExit(f"{path}: missing required columns: {', '.join(missing)}")
        return list(reader)


def write_csv(path: Path, rows: list[dict]) -> None:
    columns = REQUIRED_COLUMNS + OPTIONAL_COLUMNS + OUTPUT_COLUMNS
    extras = sorted({k for r in rows for k in r} - set(columns))
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns + extras, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def normalise(name: str) -> str:
    n = re.sub(r"[^a-z0-9 ]", " ", name.lower())
    n = re.sub(r"\b(pvt|private|ltd|limited|llp|inc|llc|corp|corporation|gmbh|technologies|india)\b", " ", n)
    return re.sub(r"\s+", " ", n).strip()


def cmd_score(args: argparse.Namespace) -> int:
    rows = read_csv(Path(args.input))
    scored, errors = score_rows(rows)
    for e in errors:
        LOG.error(e)
    scored.sort(key=lambda r: (r["tier"], -r["residual_score"]))
    write_csv(Path(args.output), scored)
    tiers = Counter(r["tier"] for r in scored)
    print(f"Scored {len(scored)} vendors -> {args.output}")
    for t in sorted(tiers):
        print(f"  Tier {t}: {tiers[t]}")
    overdue = [r["name"] for r in scored if r["next_review_date"] < date.today().isoformat()]
    if overdue:
        print(f"  Reviews overdue: {len(overdue)} (e.g. {', '.join(overdue[:5])})")
    if errors:
        print(f"{len(errors)} row(s) rejected; see log.", file=sys.stderr)
        return 2 if args.strict else 0
    return 0


def cmd_shadow(args: argparse.Namespace) -> int:
    register = {normalise(r["name"]) for r in read_csv(Path(args.register))}
    spend: dict[str, float] = defaultdict(float)
    with Path(args.billing).open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if args.vendor_col not in (reader.fieldnames or []):
            raise SystemExit(f"column '{args.vendor_col}' not found in {args.billing}")
        for row in reader:
            raw = (row.get(args.vendor_col) or "").strip()
            if not raw:
                continue
            key = normalise(raw)
            if any(key == r or key in r or r in key for r in register if r):
                continue
            cost = 0.0
            if args.cost_col:
                try:
                    cost = float((row.get(args.cost_col) or "0").replace(",", ""))
                except ValueError:
                    cost = 0.0
            spend[raw] += cost
    if not spend:
        print("No unregistered vendors found in the billing export.")
        return 0
    print(f"{len(spend)} candidate shadow vendor(s):")
    for name, cost in sorted(spend.items(), key=lambda kv: -kv[1]):
        print(f"  {name}" + (f"  (spend {cost:,.2f})" if args.cost_col else ""))
    return 0


def cmd_upload(args: argparse.Namespace) -> int:
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        LOG.error("boto3 is required for the upload command: pip install boto3")
        return 1

    region = os.environ.get("AWS_REGION")
    bucket = os.environ.get("VENDOR_REGISTER_BUCKET")
    kms_key = os.environ.get("VENDOR_REGISTER_KMS_KEY_ID")
    prefix = os.environ.get("VENDOR_REGISTER_PREFIX", "vendor-register/")
    missing = [n for n, v in (("AWS_REGION", region), ("VENDOR_REGISTER_BUCKET", bucket),
                              ("VENDOR_REGISTER_KMS_KEY_ID", kms_key)) if not v]
    if missing:
        LOG.error("Missing environment variables: %s", ", ".join(missing))
        return 1
    path = Path(args.file)
    if not path.is_file():
        LOG.error("File not found: %s", path)
        return 1
    key = f"{prefix}{date.today().isoformat()}/{path.name}"
    try:
        s3 = boto3.client("s3", region_name=region)
        with path.open("rb") as fh:
            s3.put_object(Bucket=bucket, Key=key, Body=fh,
                          ServerSideEncryption="aws:kms", SSEKMSKeyId=kms_key,
                          ContentType="text/csv")
    except ClientError as exc:
        LOG.error("S3 rejected the upload: %s", exc.response.get("Error", {}).get("Code", exc))
        return 1
    except BotoCoreError as exc:
        LOG.error("AWS SDK error: %s", exc)
        return 1
    print(f"Uploaded to s3://{bucket}/{key}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("score", help="score a vendor CSV")
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--strict", action="store_true", help="exit 2 if any row is rejected")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("shadow", help="find vendors in billing data that are not in the register")
    p.add_argument("--register", required=True)
    p.add_argument("--billing", required=True)
    p.add_argument("--vendor-col", required=True, help="column holding the vendor/product name")
    p.add_argument("--cost-col", help="optional column holding cost")
    p.set_defaults(func=cmd_shadow)

    p = sub.add_parser("upload", help="upload a CSV to the encrypted register bucket")
    p.add_argument("--file", required=True)
    p.set_defaults(func=cmd_upload)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(message)s")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
