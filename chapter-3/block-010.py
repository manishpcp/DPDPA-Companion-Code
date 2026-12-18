#!/usr/bin/env python3
"""
kk_register.py - validate the DPDPA obligations register (YAML) and generate
Markdown, CSV and JSON outputs. Optionally upload outputs to the evidence bucket
and compare register IDs with Audit Manager custom controls.

Usage:
  python3 kk_register.py register/kk-register.yaml --outdir ./out
  python3 kk_register.py register/kk-register.yaml --outdir ./out --upload
  python3 kk_register.py register/kk-register.yaml --outdir ./out --check-audit-manager --fail-on-drift

Environment variables (only when the matching flag is used):
  AWS_REGION             region for AWS calls
  KK_EVIDENCE_BUCKET     target bucket for --upload
  KK_EVIDENCE_PREFIX     key prefix (default: register)
  KK_EVIDENCE_KMS_KEY_ID optional KMS key for SSE-KMS (otherwise bucket default applies)

Exit codes: 0 ok, 1 validation errors, 2 setup or I/O error, 3 drift (with --fail-on-drift).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML is required (pip install pyyaml).", file=sys.stderr)
    sys.exit(2)

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

BOTO_CFG = Config(retries={"max_attempts": 5, "mode": "standard"}, connect_timeout=5, read_timeout=20)

REQUIRED = [
    "id", "title", "domain", "source", "statement", "binds", "owner",
    "control_ids", "evidence_ids", "review_frequency", "chapter", "status", "verify",
]
FREQ_DAYS: Dict[str, Optional[int]] = {
    "fortnightly": 14, "monthly": 31, "quarterly": 92,
    "semi-annual": 184, "annual": 366, "event-driven": None,
}
STATUSES = {"planned", "in-progress", "operating", "gap"}
BINDS = {
    "Data Fiduciary", "Significant Data Fiduciary", "Data Processor",
    "Consent Manager", "Data Principal", "Board", "Central Government",
}
OBL_RE = re.compile(r"^OBL-\d{3}$")
CTL_RE = re.compile(r"^CTL-\d{3}[a-z]?$")
EVD_RE = re.compile(r"^EVD-\d{3}[a-z]?$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_register(path: Path) -> Dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as exc:
        raise SystemExit(f"ERROR: cannot read register: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("obligations"), list):
        raise SystemExit("ERROR: register must contain an 'obligations' list.")
    return data


def validate(reg: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    seen: set = set()
    for idx, row in enumerate(reg["obligations"], start=1):
        if not isinstance(row, dict):
            errors.append(f"row #{idx}: obligation must be a mapping")
            continue
        label = row.get("id", f"row #{idx}")
        for key in REQUIRED:
            if key not in row or row[key] in (None, "", []):
                errors.append(f"{label}: missing required field '{key}'")
        oid = str(row.get("id", ""))
        if not OBL_RE.match(oid):
            errors.append(f"{label}: id must look like OBL-001")
        if oid in seen:
            errors.append(f"{label}: duplicate id")
        seen.add(oid)
        for key, options in (("binds", BINDS), ("review_frequency", FREQ_DAYS), ("status", STATUSES)):
            value = row.get(key)
            if value is not None and (not isinstance(value, str) or value not in options):
                errors.append(f"{label}: {key} must be one of {sorted(options)}")
        if "chapter" in row and type(row["chapter"]) is not int:
            errors.append(f"{label}: chapter must be an integer")
        if "verify" in row and not isinstance(row["verify"], bool):
            errors.append(f"{label}: verify must be true or false")
        for key, pattern in (("control_ids", CTL_RE), ("evidence_ids", EVD_RE)):
            ids = row.get(key, [])
            if ids is None:
                continue
            if not isinstance(ids, list):
                errors.append(f"{label}: {key} must be a list")
                continue
            for item in ids:
                if not pattern.fullmatch(str(item)):
                    errors.append(f"{label}: invalid identifier '{item}' in {key}")
        lr = row.get("last_reviewed")
        if lr is not None:
            try:
                date.fromisoformat(str(lr))
            except ValueError:
                errors.append(f"{label}: last_reviewed must be YYYY-MM-DD")
    return errors


def review_state(row: Dict[str, Any], today: date) -> str:
    days = FREQ_DAYS.get(row["review_frequency"])
    if days is None:
        return "event-driven"
    lr = row.get("last_reviewed")
    if not lr:
        return "NEVER REVIEWED"
    due = date.fromisoformat(str(lr)) + timedelta(days=days)
    return f"OVERDUE (was due {due})" if due < today else f"due {due}"


def cell(value: Any) -> str:
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value)
    return str(value).replace("|", "\\|").replace("\n", " ")


def to_markdown(reg: Dict[str, Any], digest: str) -> str:
    meta = reg.get("metadata", {})
    today = date.today()
    lines = [
        f"# {meta.get('title', 'DPDPA Obligations Register')}",
        "",
        f"- Version: {meta.get('version', 'n/a')}",
        f"- Baseline: {meta.get('baseline', 'n/a')}",
        f"- Register SHA-256: `{digest}`",
        f"- Generated (UTC): {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "- Every row with verify = true must be checked against gazette text before reliance.",
        "",
        "| ID | Source | Obligation | Owner | Control | Evidence | Review | Next review | Ch. | Status | Verify |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in reg["obligations"]:
        lines.append("| " + " | ".join(cell(x) for x in [
            r["id"], r["source"], r["statement"], r["owner"], r["control_ids"],
            r["evidence_ids"], r["review_frequency"], review_state(r, today),
            r["chapter"], r["status"], "yes" if r["verify"] else "no",
        ]) + " |")
    counts: Dict[str, int] = {}
    for r in reg["obligations"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    lines += ["", "## Status summary", ""] + [f"- {k}: {v}" for k, v in sorted(counts.items())]
    return "\n".join(lines) + "\n"


def write_csv(reg: Dict[str, Any], path: Path) -> None:
    fields = REQUIRED + ["last_reviewed"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for r in reg["obligations"]:
            row = dict(r)
            row["control_ids"] = ";".join(map(str, r["control_ids"]))
            row["evidence_ids"] = ";".join(map(str, r["evidence_ids"]))
            writer.writerow(row)


def upload(files: List[Path], digest: str) -> None:
    bucket = os.environ.get("KK_EVIDENCE_BUCKET", "").strip()
    region = os.environ.get("AWS_REGION", "").strip()
    if not bucket or not region:
        raise SystemExit("ERROR: --upload needs KK_EVIDENCE_BUCKET and AWS_REGION.")
    prefix = os.environ.get("KK_EVIDENCE_PREFIX", "register").strip("/")
    kms = os.environ.get("KK_EVIDENCE_KMS_KEY_ID", "").strip()
    s3 = boto3.client("s3", region_name=region, config=BOTO_CFG)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for f in files:
        extra: Dict[str, Any] = {"Metadata": {"register-sha256": digest}}
        if kms:
            extra.update(ServerSideEncryption="aws:kms", SSEKMSKeyId=kms)
        key = f"{prefix}/{stamp}/{f.name}"
        try:
            with f.open("rb") as fh:
                s3.put_object(Bucket=bucket, Key=key, Body=fh, **extra)
            print(f"uploaded {f.name} -> s3://{bucket}/{key}")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            raise SystemExit(f"ERROR: upload of {f.name} failed ({code}).") from exc


def audit_manager_drift(reg: Dict[str, Any]) -> Dict[str, List[str]]:
    region = os.environ.get("AWS_REGION", "").strip()
    if not region:
        raise SystemExit("ERROR: --check-audit-manager needs AWS_REGION.")
    am = boto3.client("auditmanager", region_name=region, config=BOTO_CFG)
    names: List[str] = []
    token: Optional[str] = None
    while True:
        kwargs: Dict[str, Any] = {"controlType": "Custom", "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        resp = am.list_controls(**kwargs)
        names += [c.get("name", "") for c in resp.get("controlMetadataList", [])]
        token = resp.get("nextToken")
        if not token:
            break
    found = {m.group(1) for n in names if (m := re.match(r"^(OBL-\d{3})\b", n))}
    wanted = {r["id"] for r in reg["obligations"]}
    return {"missing_in_audit_manager": sorted(wanted - found),
            "unknown_in_audit_manager": sorted(found - wanted)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate the DPDPA obligations register")
    ap.add_argument("register", type=Path)
    ap.add_argument("--outdir", type=Path, default=Path("./out"))
    ap.add_argument("--upload", action="store_true")
    ap.add_argument("--check-audit-manager", action="store_true")
    ap.add_argument("--fail-on-drift", action="store_true")
    args = ap.parse_args()

    reg = load_register(args.register)
    errors = validate(reg)
    if errors:
        print("VALIDATION FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    digest = sha256_file(args.register)
    try:
        args.outdir.mkdir(parents=True, exist_ok=True)
        md_path = args.outdir / "register.md"
        csv_path = args.outdir / "register.csv"
        json_path = args.outdir / "register.json"
        manifest_path = args.outdir / "manifest.json"
        md_path.write_text(to_markdown(reg, digest), encoding="utf-8")
        write_csv(reg, csv_path)
        json_path.write_text(json.dumps(reg, indent=2, default=str), encoding="utf-8")
        manifest_path.write_text(json.dumps({
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "register_file": args.register.name,
            "register_sha256": digest,
            "obligations": len(reg["obligations"]),
            "verify_flags_open": sum(1 for r in reg["obligations"] if r["verify"]),
        }, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"ERROR: cannot write outputs: {exc}", file=sys.stderr)
        return 2
    print(f"OK: {len(reg['obligations'])} obligations validated; outputs in {args.outdir}")

    try:
        if args.upload:
            upload([md_path, csv_path, json_path, manifest_path], digest)
        if args.check_audit_manager:
            drift = audit_manager_drift(reg)
            print(json.dumps(drift, indent=2))
            if args.fail_on_drift and any(drift.values()):
                return 3
    except NoCredentialsError:
        print("ERROR: no AWS credentials found.", file=sys.stderr)
        return 2
    except (ClientError, BotoCoreError) as exc:
        print(f"ERROR: AWS call failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
