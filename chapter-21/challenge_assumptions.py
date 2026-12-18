#!/usr/bin/env python3
"""Ask an Amazon Bedrock model to challenge the penalty model's assumptions.

Environment variables:
    AWS_REGION        region hosting Bedrock access (for example ap-south-1)
    BEDROCK_MODEL_ID  model or inference-profile ID enabled in your account

Input: assumptions.yaml and summary.json from penalty_exposure_model.py.
Only model parameters are sent. Never send personal data to the model.
Output: challenge_report.md, stamped as AI-generated and unreviewed.
"""
import argparse
import json
import os
import sys
from pathlib import Path

import yaml

SYSTEM_PROMPT = """You are a sceptical quantitative risk reviewer for a privacy-compliance programme.
Rules:
1. Challenge assumptions; do not endorse them.
2. Cite the provision and official source for any Section, Rule, penalty ceiling or commencement date
   you rely on. List claims you cannot substantiate separately.
3. Do not invent enforcement precedents, statistics or benchmarks. If a base rate is needed, say
   what kind of evidence would supply it.
4. Return Markdown with the headings: Weakest assumptions, Missing scenarios, Correlations ignored,
   False-precision risks, Evidence we should collect, Questions for the board."""

USER_TEMPLATE = """Review this illustrative DPDPA penalty exposure model.

ASSUMPTIONS (YAML):
{assumptions}

LAST RUN SUMMARY (JSON):
{summary}

For each obligation with evidence_grade 'low', propose one observable data source that would
improve the estimate. Flag any parameter where a 20 percent change would alter the board-level
conclusion (risk_appetite.within_appetite)."""


def build_prompt(cfg_path: Path, summary_path: Path) -> str:
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    for key in ("owner", "reviewed_by"):
        cfg.get("meta", {}).pop(key, None)  # data minimisation: no names to the model
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary.pop("config_sha256", None)
    return USER_TEMPLATE.format(assumptions=yaml.safe_dump(cfg, sort_keys=False),
                                summary=json.dumps(summary, indent=2))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--summary", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("challenge_report.md"))
    args = ap.parse_args()

    region, model_id = os.environ.get("AWS_REGION"), os.environ.get("BEDROCK_MODEL_ID")
    if not region or not model_id:
        print("Set AWS_REGION and BEDROCK_MODEL_ID", file=sys.stderr)
        return 2
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        print("boto3 is required", file=sys.stderr)
        return 2
    try:
        prompt = build_prompt(args.config, args.summary)
    except (OSError, yaml.YAMLError, json.JSONDecodeError) as exc:
        print(f"Cannot read inputs: {exc}", file=sys.stderr)
        return 2
    try:
        client = boto3.client("bedrock-runtime", region_name=region)
        resp = client.converse(
            modelId=model_id,
            system=[{"text": SYSTEM_PROMPT}],
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 2000, "temperature": 0.2},
        )
        text = resp["output"]["message"]["content"][0]["text"]
    except (ClientError, BotoCoreError, KeyError, IndexError) as exc:
        print(f"Bedrock call failed: {exc}", file=sys.stderr)
        return 3
    banner = ("> **AI-GENERATED CHALLENGE NOTES - UNREVIEWED.** Nothing below is evidence. "
              "A named human reviewer must accept or reject each point before any change to assumptions.yaml.\n\n")
    args.out.write_text(banner + text, encoding="utf-8")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
