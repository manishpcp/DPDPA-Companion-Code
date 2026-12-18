#!/usr/bin/env bash
# dpdpa-discovery.sh : enable Macie, create Indian-ID custom identifiers, run a discovery job.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="${AWS_REGION}"

: "${TARGET_BUCKETS:?Set TARGET_BUCKETS to a space-separated list of bucket names to scan}"
: "${GLUE_DB:?Set GLUE_DB (Glue database for the RoPA catalog)}"
: "${ATHENA_WORKGROUP:?Set ATHENA_WORKGROUP (workgroup with a configured results location)}"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
echo "Using account ${ACCOUNT_ID} in ${AWS_REGION}"

# ---------------------------------------------------------------------------
# 1. Enable Macie if it is not already enabled
# ---------------------------------------------------------------------------
if ! aws macie2 get-macie-session >/dev/null 2>&1; then
  aws macie2 enable-macie \
    --finding-publishing-frequency FIFTEEN_MINUTES \
    --status ENABLED
fi

# ---------------------------------------------------------------------------
# 2. Custom data identifiers for Indian ID patterns
#    NOTE: Macie regex is a PCRE subset and cannot run checksums (e.g. Verhoeff).
#    Always test with synthetic strings first (step 3).
# ---------------------------------------------------------------------------
create_cdi() {
  local name="$1" regex="$2" distance="$3"; shift 3
  aws macie2 create-custom-data-identifier \
    --name "${name}" \
    --description "DPDPA discovery: ${name} (pattern match only; expect false positives)" \
    --regex "${regex}" \
    --keywords "$@" \
    --maximum-match-distance "${distance}" \
    --query 'customDataIdentifierId' --output text
}

AADHAAR_ID="$(create_cdi dpdpa-aadhaar-like '\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b' 50 aadhaar aadhar uidai uid)"
PAN_ID="$(create_cdi dpdpa-pan '\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b' 50 pan "permanent account number" income-tax)"
MOBILE_ID="$(create_cdi dpdpa-in-mobile '\b(\+?91[ -]?)?[6-9][0-9]{9}\b' 30 phone mobile msisdn contact whatsapp)"
VOTER_ID="$(create_cdi dpdpa-voter-id '\b[A-Z]{3}[0-9]{7}\b' 40 epic voter "election card")"
UPI_ID="$(create_cdi dpdpa-upi-vpa '\b[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}\b' 30 upi vpa "payment address")"
CDI_IDS="${AADHAAR_ID} ${PAN_ID} ${MOBILE_ID} ${VOTER_ID} ${UPI_ID}"

# ---------------------------------------------------------------------------
# 3. Test a pattern against SYNTHETIC text (never real personal data)
# ---------------------------------------------------------------------------
aws macie2 test-custom-data-identifier \
  --regex '\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b' \
  --keywords pan \
  --maximum-match-distance 50 \
  --sample-text "pan on file: ABCPD1234E (synthetic test string)"

# ---------------------------------------------------------------------------
# 4. Create a one-time classification job over the target buckets
# ---------------------------------------------------------------------------
BUCKETS_JSON="$(printf '%s\n' ${TARGET_BUCKETS} | jq -R . | jq -s .)"
JOB_DEF_FILE="$(mktemp)"
jq -n --arg acct "${ACCOUNT_ID}" --argjson buckets "${BUCKETS_JSON}" \
  '{bucketDefinitions: [{accountId: $acct, buckets: $buckets}]}' > "${JOB_DEF_FILE}"

JOB_ID="$(aws macie2 create-classification-job \
  --job-type ONE_TIME \
  --name "dpdpa-discovery-$(date +%Y%m%d%H%M)" \
  --s3-job-definition "file://${JOB_DEF_FILE}" \
  --managed-data-identifier-selector ALL \
  --custom-data-identifier-ids ${CDI_IDS} \
  --sampling-percentage 100 \
  --query jobId --output text)"
echo "Started Macie job ${JOB_ID}"

# Continue to the findings only after the one-time job completes.
while true; do
  STATUS="$(aws macie2 describe-classification-job --job-id "${JOB_ID}" --query jobStatus --output text)"
  echo "Job status: ${STATUS}"
  case "${STATUS}" in
    COMPLETE) break ;;
    RUNNING) sleep 60 ;;
    *) printf 'Macie job did not complete (%s): %s\n' "${STATUS}" "${JOB_ID}" >&2; exit 1 ;;
  esac
done

# ---------------------------------------------------------------------------
# 5. Summarise findings per bucket (counts only; no sample values retrieved)
# ---------------------------------------------------------------------------
aws macie2 get-finding-statistics \
  --group-by resourcesAffected.s3Bucket.name \
  --finding-criteria '{"criterion":{"category":{"eq":["CLASSIFICATION"]},"archived":{"eq":["false"]}}}' \
  --size 25

# ---------------------------------------------------------------------------
# 6. Resource Explorer: inventory data stores (run per resource type)
# ---------------------------------------------------------------------------
# Create a local index if needed, then wait for get-index to report ACTIVE:
# aws resource-explorer-2 create-index
# aws resource-explorer-2 get-index --query State --output text
INDEX_STATE="$(aws resource-explorer-2 get-index --query State --output text)"
[[ "${INDEX_STATE}" == ACTIVE ]] || { printf 'Resource Explorer index is %s\n' "${INDEX_STATE}" >&2; exit 1; }
VIEW_ARN="$(aws resource-explorer-2 list-views --query 'Views[?contains(@, `/dpdpa-inventory/`)] | [0]' --output json | jq -r '. // empty')"
if [ -z "${VIEW_ARN}" ] || [ "${VIEW_ARN}" = "None" ]; then
  VIEW_ARN="$(aws resource-explorer-2 create-view --view-name dpdpa-inventory \
    --included-properties Name=tags --query View.ViewArn --output text)"
fi
for RT in rds:db dynamodb:table s3:bucket opensearch:domain redshift:cluster; do
  echo "== ${RT} =="
  aws resource-explorer-2 search --view-arn "${VIEW_ARN}" \
    --query-string "resourcetype:${RT}" \
    --query 'Resources[].Arn' --output text
done

# ---------------------------------------------------------------------------
# 7. Config advanced query (requires an active Config recorder)
# ---------------------------------------------------------------------------
aws configservice select-resource-config \
  --expression "SELECT resourceId, resourceType, awsRegion, tags WHERE resourceType IN ('AWS::S3::Bucket','AWS::RDS::DBInstance','AWS::DynamoDB::Table')" \
  --query 'Results' --output text

# Require data-governance tags on new data stores
aws configservice put-config-rule --config-rule '{
  "ConfigRuleName": "dpdpa-required-data-tags",
  "Source": {"Owner": "AWS", "SourceIdentifier": "REQUIRED_TAGS"},
  "InputParameters": "{\"tag1Key\":\"data_class\",\"tag2Key\":\"purpose\",\"tag3Key\":\"owner\"}",
  "Scope": {"ComplianceResourceTypes": ["AWS::S3::Bucket","AWS::RDS::DBInstance","AWS::DynamoDB::Table"]}
}'

# ---------------------------------------------------------------------------
# 8. Glue database and Lake Formation LF-Tags (purpose / class / owner)
# ---------------------------------------------------------------------------
aws glue create-database --database-input "Name=${GLUE_DB},Description=DPDPA discovery catalog" 2>/dev/null || true

aws lakeformation create-lf-tag --tag-key data_class --tag-values tier1 tier2 tier3 tier4 2>/dev/null || true
aws lakeformation create-lf-tag --tag-key purpose --tag-values order-fulfilment payments fraud-prevention marketing analytics support unassigned 2>/dev/null || true

# Example: tag one cataloged table (set TABLE_NAME in your environment)
if [ -n "${TABLE_NAME:-}" ]; then
  aws lakeformation add-lf-tags-to-resource \
    --resource "{\"Table\":{\"DatabaseName\":\"${GLUE_DB}\",\"Name\":\"${TABLE_NAME}\"}}" \
    --lf-tags '[{"TagKey":"data_class","TagValues":["tier3"]},{"TagKey":"purpose","TagValues":["analytics"]}]'
fi

# ---------------------------------------------------------------------------
# 9. Athena: profile a cataloged table with AGGREGATES only
# ---------------------------------------------------------------------------
if [ -n "${TABLE_NAME:-}" ] && [ -n "${PHONE_COLUMN:-}" ]; then
  QID="$(aws athena start-query-execution \
    --work-group "${ATHENA_WORKGROUP}" \
    --query-execution-context "Database=${GLUE_DB}" \
    --query-string "SELECT COUNT(*) AS rows_total, COUNT_IF(\"${PHONE_COLUMN}\" IS NULL) AS nulls, COUNT_IF(REGEXP_LIKE(CAST(\"${PHONE_COLUMN}\" AS VARCHAR), '^(\\+?91)?[6-9][0-9]{9}\$')) AS phone_like FROM \"${TABLE_NAME}\"" \
    --query QueryExecutionId --output text)"
  echo "Athena query: ${QID}"
fi
