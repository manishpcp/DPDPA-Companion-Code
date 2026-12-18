# messages.json
# [{"role":"user","content":[{"text":"<paste the user message here>"}]}]

aws bedrock-runtime converse \
  --region "${AWS_REGION}" \
  --model-id "${KK_BEDROCK_MODEL_ID}" \
  --system '[{"text":"<paste system prompt here>"}]' \
  --messages file://messages.json \
  --inference-config '{"maxTokens":2000,"temperature":0}' \
  --query 'output.message.content[0].text' --output text > draft-output.json

# Schema-validate before any human sees it
python3 -m json.tool draft-output.json > /dev/null && echo "valid JSON" || echo "REJECT: invalid JSON"
