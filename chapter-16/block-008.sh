export AWS_REGION="${AWS_REGION:-ap-south-1}"
export BEDROCK_MODEL_ID="<your approved model or inference profile ID>"   # never hard-code in scripts
export GUARDRAIL_ID="<from terraform output guardrail_id>"
export GUARDRAIL_VERSION="DRAFT"        # use a numbered version in production

# Build the message file from the prompt below, then:
aws bedrock-runtime converse \
  --model-id "${BEDROCK_MODEL_ID}" \
  --messages file://dpia_prefill_messages.json \
  --system file://dpia_prefill_system.json \
  --inference-config '{"maxTokens":3500,"temperature":0}' \
  --guardrail-config "guardrailIdentifier=${GUARDRAIL_ID},guardrailVersion=${GUARDRAIL_VERSION}" \
  --output json > dpia_prefill_response.json

jq -r '.output.message.content[0].text' dpia_prefill_response.json > dpia_draft.json
