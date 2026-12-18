#!/usr/bin/env bash
set -euo pipefail
export AWS_REGION="${AWS_REGION:-ap-south-1}" AWS_DEFAULT_REGION="${AWS_REGION:-ap-south-1}"
: "${EVIDENCE_BUCKET:?set from terraform output evidence_bucket_name}"
: "${COLLECTOR_FUNCTION:?set from terraform output collector_function_name}"
: "${TRAIL_LOG_GROUP:?set to /aws/cloudtrail/<trail name>}"

# 1. Which SCPs are attached to an OU?
aws organizations list-policies-for-target --target-id "$OU_ID" --filter SERVICE_CONTROL_POLICY \
  --query 'Policies[].[Name,Id]' --output table

# 2. Run the collector now (daily mode) and read the summary
aws lambda invoke --function-name "$COLLECTOR_FUNCTION" \
  --cli-binary-format raw-in-base64-out --payload '{"mode":"daily"}' /tmp/collector-out.json >/dev/null
jq '{score_percent, counts, failing}' /tmp/collector-out.json

# 3. Prove log immutability settings on the archive bucket
aws s3api get-object-lock-configuration --bucket "$LOG_BUCKET_NAME"
aws s3api get-bucket-versioning --bucket "$LOG_BUCKET_NAME"

# 4. Residency evidence: denied calls outside the India regions in the last 7 days (CloudWatch Logs Insights)
QID=$(aws logs start-query --log-group-name "$TRAIL_LOG_GROUP" \
  --start-time "$(date -u -d '-7 days' +%s)" --end-time "$(date -u +%s)" \
  --query-string 'fields @timestamp, awsRegion, eventSource, eventName, userIdentity.arn
    | filter errorCode like /AccessDenied|UnauthorizedOperation/ and awsRegion not in ["ap-south-1","ap-south-2"]
    | sort @timestamp desc | limit 50' --query queryId --output text)
sleep 10
aws logs get-query-results --query-id "$QID"

# 5. Verify an evidence manifest: recompute each file's SHA-256 and compare
DAY="$(date -u +%Y/%m/%d)"
aws s3 cp "s3://${EVIDENCE_BUCKET}/manifest/${DAY}/manifest.json" /tmp/manifest.json --only-show-errors
jq -r '.items[] | [.key, .sha256] | @tsv' /tmp/manifest.json | while IFS=$'\t' read -r key expected; do
  actual=$(aws s3 cp "s3://${EVIDENCE_BUCKET}/${key}" - --only-show-errors | sha256sum | cut -d' ' -f1)
  [[ "$actual" == "$expected" ]] && echo "OK   $key" || echo "FAIL $key"
done

# 6. Organization-wide key inventory from the Config aggregator (security account)
aws configservice select-aggregate-resource-config --configuration-aggregator-name "$AGGREGATOR_NAME" \
  --expression "SELECT accountId, awsRegion, resourceId WHERE resourceType = 'AWS::KMS::Key'"

# 7. Any security-service tampering attempts (management account trail group)
aws logs filter-log-events --log-group-name "$TRAIL_LOG_GROUP" \
  --filter-pattern '{ ($.eventName = "StopLogging") || ($.eventName = "DeleteTrail") }' --max-items 20
