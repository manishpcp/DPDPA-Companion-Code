# Describe one model card (name from list-model-cards output)
aws sagemaker describe-model-card --model-card-name "${MODEL_CARD_NAME}" --output json

# Inspect a guardrail
aws bedrock get-guardrail --guardrail-identifier "${GUARDRAIL_ID}" --output json

# Recent model monitoring executions for one schedule
aws sagemaker list-monitoring-executions \
  --monitoring-schedule-name "${MONITORING_SCHEDULE_NAME}" --max-results 10

# Which Config rules are non-compliant?
aws configservice describe-compliance-by-config-rule \
  --compliance-types NON_COMPLIANT --output table
