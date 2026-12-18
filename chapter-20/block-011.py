import json, os, boto3

def ask_model(system_prompt: str, user_payload: dict) -> str:
    client = boto3.client("bedrock-runtime", region_name=os.environ["AWS_REGION"])
    response = client.converse(
        modelId=os.environ["BEDROCK_MODEL_ID"],          # never hardcode model strings
        system=[{"text": system_prompt}],
        messages=[{"role": "user", "content": [{"text": json.dumps(user_payload)}]}],
        inferenceConfig={"temperature": 0.0, "maxTokens": 4000},
    )
    return response["output"]["message"]["content"][0]["text"]
