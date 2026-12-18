#!/usr/bin/env python3
"""
Classify processing activities with Amazon Bedrock for HUMAN REVIEW.

Environment variables
---------------------
BEDROCK_MODEL_ID    Model or inference-profile ID (required, never hardcoded)
BEDROCK_REGION      Region for the Bedrock runtime (default: ap-south-1)
INPUT_FILE          JSON list of activity objects (default: activities.json)
OUTPUT_FILE         JSON output for reviewers (default: role_proposals.json)
SYSTEM_PROMPT_FILE  Path to the system prompt text (default: system_prompt.txt)
"""

import json
import logging
import os
import sys

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("role-classifier")

REQUIRED_KEYS = {
    "activity_id", "proposed_role", "counterparty_roles", "question_answers",
    "confidence", "contract_implications", "open_questions", "escalate_to_counsel",
}
ALLOWED_ROLES = {"fiduciary", "joint_fiduciary", "processor", "not_in_scope"}

USER_TEMPLATE = (
    "Activity ID: {activity_id}\n"
    "Organisation: {org_name}\n"
    "Activity description: {description}\n"
    "Data Principal category: {principal}\n"
    "Data classes: {data_classes}\n"
    "Counterparties and what they do: {counterparties}\n"
    "Relevant contract clauses (verbatim excerpts, no personal data): {clauses}\n"
)


def validate(payload: dict) -> list:
    problems = []
    missing = REQUIRED_KEYS - payload.keys()
    if missing:
        problems.append(f"missing keys: {sorted(missing)}")
    if payload.get("proposed_role") not in ALLOWED_ROLES:
        problems.append("proposed_role outside allowed set")
    return problems


def extract_json(text: str) -> dict:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text.split("\n", 1)[1] if "\n" in text else text
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in model output")
    return json.loads(text[start : end + 1])


def main() -> int:
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    if not model_id:
        log.error("BEDROCK_MODEL_ID is not set.")
        return 2

    region = os.environ.get("BEDROCK_REGION", "ap-south-1")
    input_file = os.environ.get("INPUT_FILE", "activities.json")
    output_file = os.environ.get("OUTPUT_FILE", "role_proposals.json")
    prompt_file = os.environ.get("SYSTEM_PROMPT_FILE", "system_prompt.txt")

    try:
        with open(prompt_file, encoding="utf-8") as fh:
            system_prompt = fh.read()
        with open(input_file, encoding="utf-8") as fh:
            activities = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        log.error("Cannot read inputs: %s", exc)
        return 3

    client = boto3.client(
        "bedrock-runtime",
        region_name=region,
        config=Config(retries={"max_attempts": 6, "mode": "adaptive"}, read_timeout=120),
    )

    results = []
    for act in activities:
        activity_id = act.get("activity_id", "UNKNOWN")
        try:
            response = client.converse(
                modelId=model_id,
                system=[{"text": system_prompt}],
                messages=[{
                    "role": "user",
                    "content": [{"text": USER_TEMPLATE.format(**act)}],
                }],
                inferenceConfig={"temperature": 0.0, "maxTokens": 1500},
            )
            text = response["output"]["message"]["content"][0]["text"]
            proposal = extract_json(text)
            problems = validate(proposal)
            results.append({
                "activity_id": activity_id,
                "proposal": proposal,
                "validation_problems": problems,
                "review_status": "PENDING_HUMAN_REVIEW",
                "reviewer": None,
                "final_role": None,
            })
            log.info("%s -> %s (problems: %s)", activity_id,
                     proposal.get("proposed_role"), problems or "none")
        except KeyError as exc:
            log.error("%s: missing field in act: %s", activity_id, exc)
            results.append({"activity_id": activity_id, "error": f"missing input field {exc}"})
        except (ValueError, json.JSONDecodeError) as exc:
            log.error("%s: unusable model output: %s", activity_id, exc)
            results.append({"activity_id": activity_id, "error": "unparseable model output",
                            "review_status": "MANUAL_CLASSIFICATION_REQUIRED"})
        except NoCredentialsError:
            log.error("No AWS credentials available.")
            return 2
        except (ClientError, BotoCoreError) as exc:
            log.error("%s: Bedrock call failed: %s", activity_id, exc)
            results.append({"activity_id": activity_id, "error": "bedrock call failed",
                            "review_status": "MANUAL_CLASSIFICATION_REQUIRED"})

    try:
        with open(output_file, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2, ensure_ascii=False)
    except OSError as exc:
        log.error("Cannot write %s: %s", output_file, exc)
        return 3

    log.info("Wrote %d proposals to %s", len(results), output_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
