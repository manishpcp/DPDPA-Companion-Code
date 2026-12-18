#!/usr/bin/env python3
"""
ropa_ai_drafter.py - metadata-only RoPA drafting via Amazon Bedrock (Converse API).

Environment variables:
  AWS_REGION / BEDROCK_REGION   Bedrock Region                      (default: ap-south-1)
  BEDROCK_MODEL_ID              Model or inference-profile ID       (required; never hardcode)
  BEDROCK_GUARDRAIL_ID          Optional Bedrock Guardrail ID
  BEDROCK_GUARDRAIL_VERSION     Guardrail version (required if ID set)
  ROPA_INPUT_CSV                Draft CSV from ropa_builder.py      (default: ropa_draft.csv)
  AI_REVIEW_QUEUE               Output JSONL review queue           (default: ropa_ai_review_queue.jsonl)
  PROMPT_A_SYSTEM_FILE          File containing the Prompt A system text (required)
"""
from __future__ import annotations

import csv
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("ropa_ai_drafter")

# Pre-flight patterns: block anything that looks like real personal data
BLOCK_PATTERNS = {
    "aadhaar_like": re.compile(r"\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b"),
    "pan": re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b"),
    "mobile": re.compile(r"\b(\+?91[ -]?)?[6-9][0-9]{9}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
}
REQUIRED_KEYS = {
    "activity_name", "description", "proposed_purposes", "data_categories",
    "lawful_ground_suggestion", "retention_suggestion", "open_questions_for_owner", "confidence",
}


class PreflightError(Exception):
    pass


def preflight(text: str) -> None:
    hits = [name for name, pat in BLOCK_PATTERNS.items() if pat.search(text)]
    if hits:
        raise PreflightError(f"Blocked: input matches personal-data patterns {hits}")


def build_brief(row: dict) -> dict:
    """Metadata only: no sample values are ever included."""
    return {
        "database": row["database"],
        "table": row["table"],
        "data_categories_detected": row["data_categories"],
        "detected_type_counts": "present" if int(row["finding_count"] or 0) > 0 else "none",
        "column_hints": [c.strip() for c in row["column_hints"].split(",") if c.strip()],
        "children_indicator": row["children_flag"],
        "tags": {k: row[k] for k in ("purpose", "owner", "retention", "recipients", "cross_border")},
        "risk_tier": int(row["risk_tier"]),
    }


def call_model(client, model_id: str, system_text: str, user_text: str, guardrail: dict | None) -> str:
    kwargs = {
        "modelId": model_id,
        "system": [{"text": system_text}],
        "messages": [{"role": "user", "content": [{"text": user_text}]}],
        "inferenceConfig": {"maxTokens": 1500, "temperature": 0.0},
    }
    if guardrail:
        kwargs["guardrailConfig"] = guardrail
    resp = client.converse(**kwargs)
    parts = resp["output"]["message"]["content"]
    return "".join(p.get("text", "") for p in parts)


def parse_and_validate(raw: str) -> dict:
    cleaned = raw.strip()
    fence = chr(96) * 3  # strip Markdown code fences if the model adds them
    if cleaned.startswith(fence):
        cleaned = cleaned[len(fence):]
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:]
        cleaned = cleaned.rsplit(fence, 1)[0]
    cleaned = cleaned.strip()
    data = json.loads(cleaned)
    if data.get("error") == "PERSONAL_DATA_IN_INPUT":
        raise PreflightError("Model reported personal data in input")
    missing = REQUIRED_KEYS - set(data)
    if missing:
        raise ValueError(f"Model output missing keys: {sorted(missing)}")
    return data


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    system_file = os.environ.get("PROMPT_A_SYSTEM_FILE")
    if not model_id or not system_file:
        LOG.error("BEDROCK_MODEL_ID and PROMPT_A_SYSTEM_FILE are required")
        return 2

    region = os.environ.get("BEDROCK_REGION") or os.environ.get("AWS_REGION", "ap-south-1")
    in_csv = os.environ.get("ROPA_INPUT_CSV", "ropa_draft.csv")
    queue_path = os.environ.get("AI_REVIEW_QUEUE", "ropa_ai_review_queue.jsonl")

    guardrail = None
    if os.environ.get("BEDROCK_GUARDRAIL_ID"):
        version = os.environ.get("BEDROCK_GUARDRAIL_VERSION")
        if not version:
            LOG.error("BEDROCK_GUARDRAIL_VERSION is required when BEDROCK_GUARDRAIL_ID is set")
            return 2
        guardrail = {"guardrailIdentifier": os.environ["BEDROCK_GUARDRAIL_ID"],
                     "guardrailVersion": version, "trace": "enabled"}

    try:
        with open(system_file, encoding="utf-8") as fh:
            system_text = fh.read()
        client = boto3.client(
            "bedrock-runtime", region_name=region,
            config=Config(retries={"max_attempts": 8, "mode": "adaptive"}, read_timeout=120),
        )
        ok = blocked = failed = 0
        with open(in_csv, newline="", encoding="utf-8") as src, open(queue_path, "a", encoding="utf-8") as out:
            for row in csv.DictReader(src):
                brief = json.dumps(build_brief(row), ensure_ascii=False)
                user_text = "Draft a RoPA entry for the following dataset brief.\n\nBRIEF (JSON):\n" + brief
                try:
                    preflight(system_text + user_text)
                    draft = parse_and_validate(call_model(client, model_id, system_text, user_text, guardrail))
                except PreflightError as exc:
                    LOG.warning("%s: %s", row["ropa_id"], exc)
                    blocked += 1
                    continue
                except (ValueError, json.JSONDecodeError) as exc:
                    LOG.warning("%s: unusable model output (%s)", row["ropa_id"], exc)
                    failed += 1
                    continue
                record = {
                    "ropa_id": row["ropa_id"],
                    "status": "AI_DRAFT_PENDING_REVIEW",
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "model_id_env": "BEDROCK_MODEL_ID",
                    "draft": draft,
                    "reviewer": None,
                    "approved": False,
                }
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
                ok += 1
        LOG.info("Queued %d drafts; %d blocked by pre-flight; %d unusable", ok, blocked, failed)
        return 0
    except FileNotFoundError as exc:
        LOG.error("File not found: %s", exc)
        return 2
    except (ClientError, BotoCoreError) as exc:
        LOG.error("AWS / Bedrock error: %s", exc)
        return 3


if __name__ == "__main__":
    sys.exit(main())
