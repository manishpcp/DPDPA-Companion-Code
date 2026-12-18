#!/usr/bin/env python3
"""Verify the hash chain for one subject.

Usage: python verify_chain.py <subject_id>
Env:   TABLE_NAME, HMAC_SECRET_ID, AWS_REGION (or AWS_DEFAULT_REGION)
"""
import hashlib
import hmac
import json
import os
import sys
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

CHAIN_FIELDS = [
    "subject_ref", "seq", "purpose_id", "purpose_version", "event_type",
    "notice_version", "notice_language", "channel", "ui_surface",
    "artefact_ref", "created_at", "prev_hash",
]
GENESIS_HASH = "0" * 64


def _default(obj):
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    raise TypeError(type(obj))


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    subject_id = sys.argv[1]
    try:
        table_name = os.environ["TABLE_NAME"]
        secret_id = os.environ["HMAC_SECRET_ID"]
    except KeyError as err:
        print(f"Missing environment variable: {err}", file=sys.stderr)
        return 2

    try:
        key = boto3.client("secretsmanager").get_secret_value(SecretId=secret_id)["SecretString"].encode()
        subject_ref = hmac.new(key, subject_id.encode(), hashlib.sha256).hexdigest()
        table = boto3.resource("dynamodb").Table(table_name)
        items, kwargs = [], {"KeyConditionExpression": Key("subject_ref").eq(subject_ref),
                             "ConsistentRead": True}
        while True:
            page = table.query(**kwargs)
            items.extend(page.get("Items", []))
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    except ClientError as err:
        print(f"AWS error: {err}", file=sys.stderr)
        return 3

    if not items:
        print("No events found for this subject.")
        return 1

    expected_prev, expected_seq, problems = GENESIS_HASH, 1, []
    for item in items:
        if int(item["seq"]) != expected_seq:
            problems.append(f"seq gap: expected {expected_seq}, found {int(item['seq'])}")
            expected_seq = int(item["seq"])
        if item["prev_hash"] != expected_prev:
            problems.append(f"seq {int(item['seq'])}: prev_hash does not match prior event")
        core = {f: item[f] for f in CHAIN_FIELDS}
        recomputed = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":"), default=_default).encode()
        ).hexdigest()
        if recomputed != item["event_hash"]:
            problems.append(f"seq {int(item['seq'])}: event_hash mismatch (content altered)")
        expected_prev, expected_seq = item["event_hash"], expected_seq + 1

    if problems:
        print("INTEGRITY FAILURE")
        for p in problems:
            print(" -", p)
        return 4
    print(f"OK: {len(items)} events verified, chain intact.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
