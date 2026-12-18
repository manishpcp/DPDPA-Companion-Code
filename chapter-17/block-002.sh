# Inspect and redrive dead-lettered messages after fixing the cause
aws sqs receive-message --queue-url "${DLQ_URL}" --max-number-of-messages 5 --attribute-names All
aws sqs start-message-move-task --source-arn "${DLQ_ARN}" --destination-arn "${QUEUE_ARN}"

# Tail receiver and worker logs
aws logs tail "/aws/lambda/${NAME_PREFIX}-receiver" --follow
aws logs tail "/aws/lambda/${NAME_PREFIX}-worker" --follow

# Withdrawal latency over the last hour (EMF metric)
aws cloudwatch get-metric-statistics --namespace ConsentIntegration \
  --metric-name WithdrawalLatencySeconds --dimensions Name=Service,Value=consent-worker \
  --start-time "$(date -u -d '1 hour ago' +%FT%TZ)" --end-time "$(date -u +%FT%TZ)" \
  --period 300 --statistics Maximum Average

# Replay archived events from EventBridge (after a downstream consumer outage)
aws events start-replay --replay-name "withdrawals-$(date +%s)" \
  --event-source-arn "${ARCHIVE_ARN}" --destination "{\"Arn\":\"${BUS_ARN}\"}" \
  --event-start-time "$(date -u -d '6 hours ago' +%FT%TZ)" --event-end-time "$(date -u +%FT%TZ)"
