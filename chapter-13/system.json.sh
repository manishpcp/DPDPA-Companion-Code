# system.json:   [{"text": "<system prompt above>"}]
# messages.json: [{"role":"user","content":[{"text":"<task + <spec> block with your spec text>"}]}]
mkdir -p drafts
aws bedrock-runtime converse \
  --region "${BEDROCK_REGION:-ap-south-1}" \
  --model-id "${BEDROCK_MODEL_ID:?set BEDROCK_MODEL_ID}" \
  --system file://system.json \
  --messages file://messages.json \
  --inference-config '{"maxTokens":2500,"temperature":0.1}' \
  --query 'output.message.content[0].text' --output text > drafts/child-risk-audit-AI-DRAFT.md
