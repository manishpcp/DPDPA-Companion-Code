# --- Enable DynamoDB TTL on an existing table (attribute holds epoch seconds) ---
aws dynamodb update-time-to-live \
  --table-name "${TABLE_NAME}" \
  --time-to-live-specification "Enabled=true,AttributeName=${TTL_ATTRIBUTE:-expires_at}"

# --- Apply an S3 lifecycle configuration (this REPLACES the whole configuration on the bucket) ---
cat > /tmp/lifecycle.json <<'JSON'
{
  "Rules": [
    {
      "ID": "support-exports-expiry",
      "Status": "Enabled",
      "Filter": { "Prefix": "support-exports/" },
      "Expiration": { "Days": 395 },
      "NoncurrentVersionExpiration": { "NoncurrentDays": 30 },
      "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 7 }
    },
    {
      "ID": "cleanup-expired-delete-markers",
      "Status": "Enabled",
      "Filter": {},
      "Expiration": { "ExpiredObjectDeleteMarker": true }
    }
  ]
}
JSON
aws s3api put-bucket-lifecycle-configuration \
  --bucket "${BUCKET}" --lifecycle-configuration file:///tmp/lifecycle.json

# --- Config: flag buckets with no lifecycle configuration ---
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "dpdpa-s3-lifecycle-check",
  "Source": {"Owner": "AWS", "SourceIdentifier": "S3_LIFECYCLE_POLICY_CHECK"},
  "Scope": {"ComplianceResourceTypes": ["AWS::S3::Bucket"]}
}'

# --- Crypto-shred a cohort key (IRREVERSIBLE after the waiting period; needs documented approval) ---
: "${COHORT_KEY_ID:?Set COHORT_KEY_ID to the approved cohort key}"
aws kms disable-key --key-id "${COHORT_KEY_ID}"                       # surface hidden dependencies first
aws kms schedule-key-deletion --key-id "${COHORT_KEY_ID}" --pending-window-in-days 30
# Cancellation is possible only during the waiting window:
#   aws kms cancel-key-deletion --key-id "${COHORT_KEY_ID}"

# --- Athena over S3 Inventory: objects past a retention period (adjust table and columns) ---
aws athena start-query-execution \
  --work-group "${ATHENA_WORKGROUP}" \
  --query-execution-context "Database=${INVENTORY_DB}" \
  --query-string "SELECT key, size, last_modified_date FROM \"${INVENTORY_TABLE}\" WHERE is_latest = true AND last_modified_date < date_add('day', -${RETENTION_DAYS}, current_timestamp) LIMIT 1000"
