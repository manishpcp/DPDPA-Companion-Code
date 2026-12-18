import hashlib, json, os, sys
import boto3
from botocore.exceptions import ClientError

MODEL_ID = os.environ["BEDROCK_MODEL_ID"]      # in-Region model ID or approved profile
REGION = os.environ.get("AWS_REGION", "ap-south-1")
SYSTEM = open(os.environ["SYSTEM_PROMPT_FILE"], encoding="utf-8").read()
TEMPLATE = open(os.environ["USER_PROMPT_FILE"], encoding="utf-8").read()


def review(doc_path: str) -> dict:
    text = open(doc_path, encoding="utf-8").read()
    prompt = TEMPLATE.replace("{doc_name}", os.path.basename(doc_path)).replace("{doc_text}", text)
    client = boto3.client("bedrock-runtime", region_name=REGION)
    try:
        resp = client.converse(
            modelId=MODEL_ID,
            system=[{"text": SYSTEM}],
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 3000, "temperature": 0},
        )
    except ClientError as e:
        sys.exit(f"Bedrock call failed: {e.response['Error']['Code']}")
    raw = resp["output"]["message"]["content"][0]["text"]
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        sys.exit("Model did not return valid JSON; rerun or review manually.")
    kept, dropped = [], []
    for f in data.get("findings", []):
        (kept if f.get("evidence_quote", "") and f["evidence_quote"] in text else dropped).append(f)
    return {"doc": doc_path, "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "model_id_env": "BEDROCK_MODEL_ID", "findings": kept,
            "dropped_unverifiable": dropped, "unknowns": data.get("unknowns", []),
            "status": "PENDING_HUMAN_REVIEW"}


if __name__ == "__main__":
    print(json.dumps(review(sys.argv[1]), indent=2))
