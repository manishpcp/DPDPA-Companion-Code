#!/usr/bin/env python3
"""Lint consent texts with Amazon Bedrock. No personal data should ever be passed in.

Env:   BEDROCK_MODEL_ID (required), AWS_REGION
Usage: python lint_consent_text.py purposes.json > lint_report.json
"""
import json
import os
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

LINT_PROMPT = open(os.environ.get("LINT_PROMPT_FILE", "prompt_c.txt"), encoding="utf-8").read()


def lint(client, model_id, entry):
    user_text = f"{LINT_PROMPT}\n\nPURPOSE_AND_TEXT:\n{json.dumps(entry, ensure_ascii=False)}"
    try:
        resp = client.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": user_text}]}],
            inferenceConfig={"maxTokens": 1500, "temperature": 0.0},
        )
    except (ClientError, BotoCoreError) as err:
        return {"purpose_id": entry.get("purpose_id"), "error": str(err)}

    text = "".join(b.get("text", "") for b in resp["output"]["message"]["content"])
    try:
        parsed = json.loads(text[text.index("{"): text.rindex("}") + 1])
    except ValueError:
        parsed = {"overall": "UNPARSEABLE", "raw": text[:500]}
    parsed["purpose_id"] = entry.get("purpose_id")
    parsed["needs_human_review"] = True  # always true: this is a flagging aid, not an approval
    return parsed


def main():
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    if not model_id:
        print("Set BEDROCK_MODEL_ID in the environment.", file=sys.stderr)
        return 2
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    with open(sys.argv[1], encoding="utf-8") as fh:
        entries = json.load(fh)

    client = boto3.client("bedrock-runtime")
    report = [lint(client, model_id, e) for e in entries]
    json.dump(report, sys.stdout, ensure_ascii=False, indent=2)
    return 1 if any(r.get("overall") != "PASS" for r in report) else 0


if __name__ == "__main__":
    sys.exit(main())
