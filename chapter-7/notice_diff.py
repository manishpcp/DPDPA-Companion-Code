#!/usr/bin/env python3
"""Compare notice versions, detect purpose drift, and check cross-language parity.

Usage:
  python notice_diff.py diff   --old SRC --new SRC
  python notice_diff.py parity --base SRC --other SRC [--other SRC ...]

SRC is a local JSON file or s3://bucket/key[?versionId=ID].
Exit codes: 0 = no change or editorial only, 10 = clarification, 20 = material change,
            30 = parity or completeness failure, 2 = usage or input error, 3 = AWS error.
"""
import argparse
import difflib
import json
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

LEVELS = {"NONE": 0, "EDITORIAL": 1, "CLARIFICATION": 2, "MATERIAL": 3}

# Fields that change the meaning of the processing
LIST_MATERIAL_ADD = [("layer1", "data_items"), ("layer1", "goods_services"), ("layer2", "recipient_categories")]
SCALAR_REVIEW = [("layer2", "retention")]
SCALAR_CLARIFY = [("layer1", "withdraw_url"), ("layer1", "rights_url"), ("layer1", "complaint_url")]
TEXT_EDITORIAL = [("layer1", "heading"), ("layer1", "how_to_withdraw"),
                  ("layer1", "how_to_exercise_rights"), ("layer1", "how_to_complain")]

# Minimum Rule 3 style elements that layer 1 must carry (verify against the gazette text)
REQUIRED_LAYER1 = ["purpose", "data_items", "goods_services", "withdraw_url", "rights_url", "complaint_url"]


def load_notice(src):
    if src.startswith("s3://"):
        path, _, query = src[5:].partition("?")
        bucket, _, key = path.partition("/")
        if not bucket or not key:
            raise ValueError(f"Invalid S3 source: {src}")
        extra = {}
        if query.startswith("versionId="):
            extra["VersionId"] = query.split("=", 1)[1]
        obj = boto3.client("s3").get_object(Bucket=bucket, Key=key, **extra)
        return json.loads(obj["Body"].read().decode("utf-8"))
    with open(src, encoding="utf-8") as fh:
        return json.load(fh)


def get(notice, section, field, default=None):
    if section is None:
        return notice.get(field, default)
    return (notice.get(section) or {}).get(field, default)


def completeness(notice):
    problems = []
    for field in REQUIRED_LAYER1:
        value = get(notice, "layer1", field)
        if not value:
            problems.append(f"layer1.{field} is missing or empty")
    if not notice.get("contact"):
        problems.append("contact is missing")
    return problems


def classify(old, new):
    changes, level = [], "NONE"

    def bump(new_level):
        nonlocal level
        if LEVELS[new_level] > LEVELS[level]:
            level = new_level

    if old.get("purpose_id") != new.get("purpose_id"):
        changes.append({"field": "purpose_id", "level": "MATERIAL",
                        "detail": f"{old.get('purpose_id')} -> {new.get('purpose_id')}"})
        bump("MATERIAL")

    for section, field in LIST_MATERIAL_ADD:
        o, n = set(get(old, section, field, [])), set(get(new, section, field, []))
        if n - o:
            changes.append({"field": f"{section}.{field}", "level": "MATERIAL",
                            "detail": f"added: {sorted(n - o)}"})
            bump("MATERIAL")
        if o - n:
            changes.append({"field": f"{section}.{field}", "level": "CLARIFICATION",
                            "detail": f"removed: {sorted(o - n)}"})
            bump("CLARIFICATION")

    old_purpose, new_purpose = get(old, "layer1", "purpose", ""), get(new, "layer1", "purpose", "")
    if old_purpose != new_purpose:
        ratio = difflib.SequenceMatcher(None, old_purpose, new_purpose).ratio()
        lvl = "MATERIAL" if ratio < 0.6 else "CLARIFICATION"
        changes.append({"field": "layer1.purpose", "level": lvl,
                        "detail": f"similarity {ratio:.2f}", "old": old_purpose, "new": new_purpose})
        bump(lvl)

    for section, field in SCALAR_REVIEW:
        if get(old, section, field) != get(new, section, field):
            changes.append({"field": f"{section}.{field}", "level": "MATERIAL",
                            "detail": "retention wording changed; DPO to confirm direction of change"})
            bump("MATERIAL")

    for section, field in SCALAR_CLARIFY:
        if get(old, section, field) != get(new, section, field):
            changes.append({"field": f"{section}.{field}", "level": "CLARIFICATION", "detail": "link changed"})
            bump("CLARIFICATION")

    if old.get("contact") != new.get("contact"):
        changes.append({"field": "contact", "level": "CLARIFICATION", "detail": "contact details changed"})
        bump("CLARIFICATION")

    for section, field in TEXT_EDITORIAL:
        if get(old, section, field) != get(new, section, field):
            changes.append({"field": f"{section}.{field}", "level": "EDITORIAL", "detail": "text changed"})
            bump("EDITORIAL")

    return level, changes


def text_length(notice):
    layer1 = notice.get("layer1") or {}
    total = 0
    for value in layer1.values():
        if isinstance(value, list):
            total += sum(len(v) for v in value)
        elif isinstance(value, str):
            total += len(value)
    return total


def parity(base, other):
    problems = []
    for section, field in LIST_MATERIAL_ADD:
        nb, no = len(get(base, section, field, [])), len(get(other, section, field, []))
        if nb != no:
            problems.append(f"{section}.{field}: item count {no} differs from base {nb} (merged or dropped items?)")
    for section, field in SCALAR_CLARIFY:
        if get(base, section, field) != get(other, section, field):
            problems.append(f"{section}.{field}: link differs from base")
    if base.get("purpose_id") != other.get("purpose_id"):
        problems.append("purpose_id differs from base")
    lb, lo = text_length(base), text_length(other)
    if lb:
        ratio = lo / lb
        if ratio > 1.6:
            problems.append(f"layer1 text is {ratio:.2f}x the base length (UI overflow risk)")
        elif ratio < 0.4:
            problems.append(f"layer1 text is only {ratio:.2f}x the base length (possible omission)")
    problems.extend(completeness(other))
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("diff")
    d.add_argument("--old", required=True)
    d.add_argument("--new", required=True)
    p = sub.add_parser("parity")
    p.add_argument("--base", required=True)
    p.add_argument("--other", required=True, action="append")
    args = parser.parse_args()

    try:
        if args.cmd == "diff":
            old, new = load_notice(args.old), load_notice(args.new)
            level, changes = classify(old, new)
            problems = completeness(new)
            report = {"level": level, "changes": changes, "completeness_problems": problems,
                      "old_version": old.get("version"), "new_version": new.get("version"),
                      "action": {"NONE": "none", "EDITORIAL": "publish new version",
                                 "CLARIFICATION": "publish; show at next relevant touchpoint",
                                 "MATERIAL": "DPO and legal approval; re-notice; consider re-consent"}[level]}
            json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
            print()
            if problems:
                return 30
            return {"NONE": 0, "EDITORIAL": 0, "CLARIFICATION": 10, "MATERIAL": 20}[level]

        base = load_notice(args.base)
        results, failed = {}, False
        for src in args.other:
            issues = parity(base, load_notice(src))
            results[src] = issues
            failed = failed or bool(issues)
        json.dump({"base_version": base.get("version"), "results": results}, sys.stdout,
                  ensure_ascii=False, indent=2)
        print()
        return 30 if failed else 0

    except (OSError, ValueError, json.JSONDecodeError) as err:
        print(f"Input error: {err}", file=sys.stderr)
        return 2
    except (ClientError, BotoCoreError) as err:
        print(f"AWS error: {err}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
