#!/usr/bin/env python3
"""classify_request.py - suggestion-only triage of request text via Amazon Bedrock.

Env: AWS_REGION, BEDROCK_MODEL_ID (never hardcode a model string).
Optional: BEDROCK_GUARDRAIL_ID, BEDROCK_GUARDRAIL_VERSION.
Usage: echo "text" | python3 classify_request.py
"""
import json
import os
import re
import sys

import boto3
from botocore.exceptions import ClientError

ALLOWED_TYPES = {"access", "correction", "erasure", "grievance", "nomination_register",
                 "nomination_invoke", "withdrawal_of_consent", "other"}
ALLOWED_LANG = {"en", "hi", "ta", "other"}
ALLOWED_FLAGS = {"third_party_data_likely", "mentions_shared_device",
                 "mentions_death_or_incapacity", "mentions_legal_threat",
                 "mentions_child", "injection_suspected", "abusive"}
SYSTEM_PROMPT = open(os.environ.get("CLASSIFIER_PROMPT_FILE", "prompt_a.txt")).read()
REDACTIONS = [
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"),
    (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[PAN]"),
    (re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"), "[ID12]"),
    (re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"), "[PHONE]"),
]
FALLBACK = {"request_type": "other", "language": "other", "confidence": 0.0,
            "flags": [], "summary": "Automatic triage unavailable.", "needs_human": True}


def redact(text):
    for pattern, token in REDACTIONS:
        text = pattern.sub(token, text)
    return text


def validate(raw):
    match = re.search(r"\{.*\}", raw, re.S)
    if not match:
        return dict(FALLBACK)
    try:
        data = json.loads(match.group(0))
        flags = [f for f in data.get("flags", []) if f in ALLOWED_FLAGS]
        out = {
            "request_type": data["request_type"] if data.get("request_type") in ALLOWED_TYPES else "other",
            "language": data["language"] if data.get("language") in ALLOWED_LANG else "other",
            "confidence": max(0.0, min(1.0, float(data.get("confidence", 0)))),
            "flags": flags,
            "summary": str(data.get("summary", ""))[:200],
        }
    except (ValueError, TypeError, KeyError):
        return dict(FALLBACK)
    out["needs_human"] = out["confidence"] < 0.7 or "injection_suspected" in flags
    return out


def classify(text):
    runtime = boto3.client("bedrock-runtime", region_name=os.environ["AWS_REGION"])
    kwargs = {
        "modelId": os.environ["BEDROCK_MODEL_ID"],
        "system": [{"text": SYSTEM_PROMPT}],
        "messages": [{"role": "user", "content": [
            {"text": "<request_text>\n" + redact(text)[:3000] + "\n</request_text>"}]}],
        "inferenceConfig": {"maxTokens": 400, "temperature": 0},
    }
    guardrail = os.environ.get("BEDROCK_GUARDRAIL_ID")
    if guardrail:
        kwargs["guardrailConfig"] = {"guardrailIdentifier": guardrail,
                                     "guardrailVersion": os.environ["BEDROCK_GUARDRAIL_VERSION"]}
    try:
        resp = runtime.converse(**kwargs)
        return validate(resp["output"]["message"]["content"][0]["text"])
    except (ClientError, KeyError, IndexError) as err:
        print(f"classification failed: {type(err).__name__}", file=sys.stderr)
        return dict(FALLBACK)


if __name__ == "__main__":
    print(json.dumps(classify(sys.stdin.read()), indent=2))
