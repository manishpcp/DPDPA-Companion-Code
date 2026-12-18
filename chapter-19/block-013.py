#!/usr/bin/env python3
"""Exemption triage via Amazon Bedrock. Model ID and region come from the environment."""
import json
import os
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

ALLOWED = {"LIKELY_FITS", "LIKELY_DOES_NOT_FIT", "NEEDS_COUNSEL"}


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"Missing environment variable: {name}")
    return value


def triage(system_prompt: str, user_prompt: str) -> dict:
    client = boto3.client("bedrock-runtime", region_name=_required("AWS_REGION"))
    kwargs = {
        "modelId": _required("BEDROCK_MODEL_ID"),          # never hardcode model strings
        "system": [{"text": system_prompt}],
        "messages": [{"role": "user", "content": [{"text": user_prompt}]}],
        "inferenceConfig": {"maxTokens": 2000, "temperature": 0},
    }
    guardrail_id = os.environ.get("BEDROCK_GUARDRAIL_ID", "").strip()
    if guardrail_id:
        kwargs["guardrailConfig"] = {
            "guardrailIdentifier": guardrail_id,
            "guardrailVersion": _required("BEDROCK_GUARDRAIL_VERSION"),
        }
    try:
        resp = client.converse(**kwargs)
        text = resp["output"]["message"]["content"][0]["text"]
        data = json.loads(text)
        for item in data["candidate_provisions"]:
            if item["verdict"] not in ALLOWED:
                item["verdict"] = "NEEDS_COUNSEL"          # fail closed
        return data
    except (ClientError, BotoCoreError, KeyError, IndexError, json.JSONDecodeError) as exc:
        return {
            "candidate_provisions": [],
            "retained_obligations": ["Section 8(1)", "Section 8(5)"],
            "questions_for_counsel": [f"Automated triage failed ({type(exc).__name__}); route to counsel."],
            "disclaimer": "Hypotheses for counsel; not legal advice.",
        }


if __name__ == "__main__":
    system = open(sys.argv[1], encoding="utf-8").read()
    user = open(sys.argv[2], encoding="utf-8").read()
    print(json.dumps(triage(system, user), indent=2))
