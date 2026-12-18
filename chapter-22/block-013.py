import json
import os
import pathlib
import sys

import boto3
from botocore.exceptions import ClientError

MODEL_ID = os.environ["BEDROCK_MODEL_ID"]        # in-Region model ID or approved profile
REGION = os.environ.get("AWS_REGION", "ap-south-1")
SYSTEM = pathlib.Path(os.environ["SYSTEM_PROMPT_FILE"]).read_text(encoding="utf-8")


def ask(user_prompt: str) -> dict:
    client = boto3.client("bedrock-runtime", region_name=REGION)
    try:
        resp = client.converse(
            modelId=MODEL_ID,
            system=[{"text": SYSTEM}],
            messages=[{"role": "user", "content": [{"text": user_prompt}]}],
            inferenceConfig={"maxTokens": 3000, "temperature": 0},
        )
    except ClientError as exc:
        sys.exit(f"Bedrock call failed: {exc.response['Error']['Code']}")
    raw = resp["output"]["message"]["content"][0]["text"]
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        sys.exit("Model did not return valid JSON; rerun or map manually.")


def gate(result: dict, excerpts: dict, allowed_ids: set) -> dict:
    accepted, rejected = [], []
    for m in result.get("mappings", []):
        quote = m.get("evidence_quote", "")
        quote_ok = bool(quote) and quote in excerpts.get(m.get("regime_id"), "")
        ids_ok = set(m.get("framework_ids", [])) <= allowed_ids
        reasons = [r for r, ok in (("quote_not_in_excerpt", quote_ok), ("framework_id_not_allowed", ids_ok)) if not ok]
        (accepted if not reasons else rejected).append({**m, "gate_failures": reasons})
    return {"control_id": result.get("control_id"), "accepted": accepted, "rejected": rejected,
            "not_found": result.get("not_found", []), "status": "PENDING_HUMAN_REVIEW"}


if __name__ == "__main__":
    prompt = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")      # filled-in user prompt 1
    excerpt_dir = pathlib.Path(sys.argv[2])                              # excerpts/<regime_id>.txt
    allowed = set(sys.argv[3].split(","))                                # e.g. iso27001_2022:5.24,soc2:CC7.4
    excerpts = {p.stem: p.read_text(encoding="utf-8") for p in excerpt_dir.glob("*.txt")}
    print(json.dumps(gate(ask(prompt), excerpts, allowed), indent=2))
