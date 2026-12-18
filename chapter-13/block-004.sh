# Find consent records for a child subject (parent support case)
aws dynamodb query --table-name "${RECORDS_TABLE}" --index-name subject-index \
  --key-condition-expression "subject_id = :s" \
  --expression-attribute-values "{\":s\":{\"S\":\"${CHILD_SUBJECT_ID}\"}}"

# Start a consent request (normally called by the backend; guardian username and IDs are placeholders)
aws stepfunctions start-execution --state-machine-arn "${CONSENT_STATE_MACHINE_ARN}" \
  --input "{\"child_subject_id\":\"${CHILD_SUBJECT_ID}\",\"parent_subject_id\":\"${PARENT_SUBJECT_ID}\",\"parent_username\":\"${PARENT_USERNAME}\",\"purposes\":[\"order_fulfilment\",\"delivery\"],\"notice_version\":\"${NOTICE_VERSION}\"}"

# Run the expiry sweep on demand
aws lambda invoke --function-name "${CONSENT_LAMBDA_NAME}" --cli-binary-format raw-in-base64-out \
  --payload '{"action":"sweep_expiry"}' sweep-out.json && cat sweep-out.json
