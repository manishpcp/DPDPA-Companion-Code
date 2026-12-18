#!/usr/bin/env python3
"""draft_with_bedrock.py - redact, call Bedrock Converse, write a watermarked draft. Never sends anything."""
import os, re, sys
import boto3
from botocore.exceptions import BotoCoreError, ClientError

REDACTIONS = [
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"),
    (re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"), "[PHONE]"),
    (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[PAN-LIKE]"),
    (re.compile(r"(?<!\d)\d{4}\s?\d{4}\s?\d{4}(?!\d)"), "[12-DIGIT-ID]"),
    (re.compile(r"(?<!\d)\d{9,18}(?!\d)"), "[ACCOUNT-LIKE]"),
    (re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b"), r"\1.x"),
]

def redact(text: str) -> str:
    for pattern, repl in REDACTIONS:
        text = pattern.sub(repl, text)
    return text

def main() -> int:
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    region = os.environ.get("BEDROCK_REGION") or os.environ.get("AWS_REGION", "ap-south-1")
    if not model_id:
        print("Set BEDROCK_MODEL_ID (an in-Region model or approved profile).", file=sys.stderr)
        return 2
    system_path, evidence_path, out_path = sys.argv[1:4]
    try:
        system_text = open(system_path, encoding="utf-8").read()
        evidence = redact(open(evidence_path, encoding="utf-8").read())
        client = boto3.client("bedrock-runtime", region_name=region)
        resp = client.converse(
            modelId=model_id,
            system=[{"text": system_text}],
            messages=[{"role": "user", "content": [{"text": f"<evidence>\n{evidence}\n</evidence>"}]}],
            inferenceConfig={"maxTokens": 2000, "temperature": 0.1},
        )
        text = resp["output"]["message"]["content"][0]["text"]
    except (OSError, ClientError, BotoCoreError, KeyError, IndexError) as exc:
        print(f"Drafting failed: {exc}", file=sys.stderr)
        return 1
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("AI-DRAFT: NOT REVIEWED. DO NOT SEND.\n\n" + text)
    print(f"Draft written to {out_path}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
