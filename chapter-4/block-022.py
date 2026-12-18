#!/usr/bin/env python3
"""
Draft a wave plan with Amazon Bedrock for HUMAN REVIEW.

Statutory phase dates are copied from your base file. The model cannot change them.

Environment variables
---------------------
BEDROCK_MODEL_ID    Model or inference-profile ID (required; never hardcoded)
BEDROCK_REGION      Region for the Bedrock runtime (default: ap-south-1)
ROADMAP_BASE        YAML with 'programme' and 'phases' (default: roadmap.yaml)
REGISTER_FILE       JSON list of register rows (default: register.json)
CONSTRAINTS_FILE    JSON object of constraints (default: constraints.json)
SYSTEM_PROMPT_FILE  System prompt text (default: planner_system_prompt.txt)
DRAFT_FILE          Output YAML for review (default: roadmap.draft.yaml)
NOTES_FILE          Output JSON of priorities, assumptions, risks (default: plan_notes.json)
"""

import datetime as dt
import json
import logging
import os
import sys

import boto3
import yaml
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("wave-planner")

WAVE_REQUIRED = {"id", "name", "start", "end", "target_phase", "effort_weeks", "depends_on"}


def extract_json(text: str) -> dict:
    text = text.strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in model output")
    return json.loads(text[start : end + 1])


def validate_waves(waves: list, phase_ids: set) -> list:
    problems = []
    if not isinstance(waves, list) or not waves:
        return ["waves missing or empty"]
    ids = {w.get("id") for w in waves if isinstance(w, dict)}
    for w in waves:
        if not isinstance(w, dict):
            problems.append("wave entry is not an object")
            continue
        missing = WAVE_REQUIRED - w.keys()
        if missing:
            problems.append(f"{w.get('id', '?')}: missing {sorted(missing)}")
            continue
        try:
            s, e = dt.date.fromisoformat(str(w["start"])), dt.date.fromisoformat(str(w["end"]))
            if e < s:
                problems.append(f"{w['id']}: end before start")
        except ValueError:
            problems.append(f"{w['id']}: dates must be ISO YYYY-MM-DD")
        if w["target_phase"] not in phase_ids:
            problems.append(f"{w['id']}: unknown target_phase {w['target_phase']}")
        for dep in w["depends_on"]:
            if dep not in ids:
                problems.append(f"{w['id']}: unknown dependency {dep}")
    return problems


def main() -> int:
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    if not model_id:
        log.error("BEDROCK_MODEL_ID is not set.")
        return 2

    region = os.environ.get("BEDROCK_REGION", "ap-south-1")
    base_file = os.environ.get("ROADMAP_BASE", "roadmap.yaml")
    register_file = os.environ.get("REGISTER_FILE", "register.json")
    constraints_file = os.environ.get("CONSTRAINTS_FILE", "constraints.json")
    prompt_file = os.environ.get("SYSTEM_PROMPT_FILE", "planner_system_prompt.txt")
    draft_file = os.environ.get("DRAFT_FILE", "roadmap.draft.yaml")
    notes_file = os.environ.get("NOTES_FILE", "plan_notes.json")

    try:
        with open(base_file, encoding="utf-8") as fh:
            base = yaml.safe_load(fh) or {}
        with open(register_file, encoding="utf-8") as fh:
            register = json.load(fh)
        with open(constraints_file, encoding="utf-8") as fh:
            constraints = json.load(fh)
        with open(prompt_file, encoding="utf-8") as fh:
            system_prompt = fh.read()
    except (OSError, json.JSONDecodeError, yaml.YAMLError) as exc:
        log.error("Cannot read inputs: %s", exc)
        return 3

    programme = base.get("programme") or {}
    phases = base.get("phases") or []
    if not phases:
        log.error("Base file has no phases.")
        return 3
    phase_ids = {str(p.get("id")) for p in phases}

    user_text = (
        f"AS_OF: {dt.date.today().isoformat()}\n"
        f"BUFFER_DAYS: {programme.get('buffer_days', 21)}\n"
        f"PHASES (read-only): {json.dumps(phases, default=str)}\n"
        f"CONSTRAINTS: {json.dumps(constraints)}\n"
        f"REGISTER: {json.dumps(register)}\n"
    )

    client = boto3.client(
        "bedrock-runtime",
        region_name=region,
        config=Config(retries={"max_attempts": 6, "mode": "adaptive"}, read_timeout=180),
    )

    try:
        response = client.converse(
            modelId=model_id,
            system=[{"text": system_prompt}],
            messages=[{"role": "user", "content": [{"text": user_text}]}],
            inferenceConfig={"temperature": 0.0, "maxTokens": 4000},
        )
        payload = extract_json(response["output"]["message"]["content"][0]["text"])
    except NoCredentialsError:
        log.error("No AWS credentials available.")
        return 2
    except (ClientError, BotoCoreError) as exc:
        log.error("Bedrock call failed: %s", exc)
        return 1
    except (ValueError, json.JSONDecodeError, KeyError, IndexError) as exc:
        log.error("Unusable model output: %s", exc)
        return 1

    problems = validate_waves(payload.get("waves"), phase_ids)
    if problems:
        log.error("Model output failed validation: %s", "; ".join(problems))
        return 1

    draft = {
        "programme": programme,
        "phases": phases,                      # copied from your file, never from the model
        "waves": [
            {**w, "percent_complete": 0} for w in payload["waves"]
        ],
    }
    notes = {k: payload.get(k, []) for k in
             ("activity_priority", "assumptions", "risks", "human_decisions")}
    notes["status"] = "DRAFT_PENDING_HUMAN_REVIEW"

    try:
        with open(draft_file, "w", encoding="utf-8") as fh:
            fh.write("# DRAFT: generated for human review. Not approved.\n")
            yaml.safe_dump(draft, fh, sort_keys=False, allow_unicode=True)
        with open(notes_file, "w", encoding="utf-8") as fh:
            json.dump(notes, fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        log.error("Cannot write outputs: %s", exc)
        return 3

    log.info("Wrote %s and %s. Next: python3 dpdpa_roadmap.py --config %s", draft_file, notes_file, draft_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
