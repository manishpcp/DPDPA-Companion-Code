#!/usr/bin/env python3
"""policy_pipeline.py - draft a policy with Bedrock and run deterministic checks.

Env: AWS_REGION, BEDROCK_MODEL_ID (never hardcode a model string)
Optional: BEDROCK_GUARDRAIL_ID, BEDROCK_GUARDRAIL_VERSION
Usage: python3 policy_pipeline.py template.md facts.json anchors.json prompt_a.txt out.md
"""
import json
import os
import re
import sys

import boto3
from botocore.exceptions import ClientError

CITATION = re.compile(r"\b(?:s\.|section |rule )\s?\d+(?:\(\w+\))*", re.I)
PLACEHOLDER = re.compile(r"\[(?:CONFIRM|LEGAL-CONFIRM)[^\]]*\]")


def draft(prompt_text, template, facts, anchors):
    runtime = boto3.client("bedrock-runtime", region_name=os.environ["AWS_REGION"])
    prompt = (prompt_text.replace("{template_markdown}", template)
              .replace("{facts_json}", json.dumps(facts))
              .replace("{anchors_json}", json.dumps(anchors)))
    kwargs = {
        "modelId": os.environ["BEDROCK_MODEL_ID"],
        "messages": [{"role": "user", "content": [{"text": prompt}]}],
        "inferenceConfig": {"maxTokens": 4000, "temperature": 0.2},
    }
    guardrail = os.environ.get("BEDROCK_GUARDRAIL_ID")
    if guardrail:
        kwargs["guardrailConfig"] = {"guardrailIdentifier": guardrail,
                                     "guardrailVersion": os.environ["BEDROCK_GUARDRAIL_VERSION"]}
    resp = runtime.converse(**kwargs)
    return resp["output"]["message"]["content"][0]["text"]


def check(text, template, anchors):
    allowed = {a["id"].lower() for a in anchors}
    problems = []
    cited = {re.sub(r"\s+", " ", c.lower()) for c in CITATION.findall(text)}
    unknown = sorted(c for c in cited if not any(c.startswith(a) or a.startswith(c) for a in allowed))
    if unknown:
        problems.append(f"citations not in anchors: {unknown}")
    for heading in re.findall(r"^#{1,3} .+$", template, re.M):
        if heading not in text:
            problems.append(f"missing template heading: {heading}")
    if "Open questions" not in text:
        problems.append("missing 'Open questions' section")
    return problems, len(PLACEHOLDER.findall(text))


def main(argv):
    if len(argv) != 6:
        print(__doc__)
        return 64
    template, facts, anchors, prompt, out = (open(argv[1]).read(), json.load(open(argv[2])),
                                             json.load(open(argv[3])), open(argv[4]).read(), argv[5])
    try:
        text = draft(prompt, template, facts, anchors)
    except (ClientError, KeyError, IndexError) as err:
        print(f"drafting failed: {type(err).__name__}", file=sys.stderr)
        return 1
    problems, open_items = check(text, template, anchors)
    banner = "> DRAFT - NOT APPROVED. Generated draft; requires gates G1-G5.\n\n"
    with open(out, "w") as fh:
        fh.write(banner + text)
    print(json.dumps({"output": out, "open_items": open_items, "problems": problems}, indent=2))
    return 3 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
