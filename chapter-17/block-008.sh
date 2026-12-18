export AWS_REGION="${AWS_REGION:-ap-south-1}"
export BEDROCK_MODEL_ID="<your approved model or inference profile ID>"   # never hard-code
export GUARDRAIL_ID="<guardrail identifier>"
export GUARDRAIL_VERSION="<guardrail version>"

aws bedrock-runtime converse \
  --model-id "${BEDROCK_MODEL_ID}" \
  --system file://system.json \
  --messages file://messages.json \
  --inference-config '{"maxTokens":4000,"temperature":0}' \
  --guardrail-config "guardrailIdentifier=${GUARDRAIL_ID},guardrailVersion=${GUARDRAIL_VERSION}" \
  --output json | jq -r '.output.message.content[0].text' > model_output.json
