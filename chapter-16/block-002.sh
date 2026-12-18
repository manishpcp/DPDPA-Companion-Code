#!/usr/bin/env bash
# sdf_evidence_export.sh â€” collects SDF audit evidence into a dated bundle.
# Requires: AWS CLI v2, jq. Credentials via your normal profile / SSO session.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="${AWS_REGION}"
: "${EVIDENCE_BUCKET:?Set EVIDENCE_BUCKET to the evidence bucket name (terraform output)}"
: "${DPIA_TABLE:?Set DPIA_TABLE}"
: "${MODEL_TABLE:?Set MODEL_TABLE}"
: "${EVENT_DATA_STORE_ID:?Set EVENT_DATA_STORE_ID (CloudTrail Lake event data store ID)}"
: "${AUDIT_ASSESSMENT_ID:?Set AUDIT_ASSESSMENT_ID (Audit Manager assessment ID)}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$(mktemp -d)/sdf-evidence-${STAMP}"
mkdir -p "${OUT}"
echo "Writing evidence to ${OUT}"

# 1. Identity of the person generating the bundle
aws sts get-caller-identity > "${OUT}/00-caller-identity.json"

# 2. DPIA register and model inventory (full scan, paginated by the CLI)
aws dynamodb scan --table-name "${DPIA_TABLE}"  --output json > "${OUT}/10-dpia-register.json"
aws dynamodb scan --table-name "${MODEL_TABLE}" --output json > "${OUT}/11-model-inventory.json"

# 3. AWS Config: compliance by rule
aws configservice describe-compliance-by-config-rule --output json \
  > "${OUT}/20-config-compliance-by-rule.json"

# 4. Audit Manager: assessment, evidence folders, and a report job
aws auditmanager get-assessment --assessment-id "${AUDIT_ASSESSMENT_ID}" \
  --output json > "${OUT}/30-auditmanager-assessment.json"
aws auditmanager get-evidence-folders-by-assessment --assessment-id "${AUDIT_ASSESSMENT_ID}" \
  --output json > "${OUT}/31-auditmanager-evidence-folders.json"
# Report generation needs a report destination bucket configured in Audit Manager settings.
aws auditmanager create-assessment-report \
  --name "sdf-report-${STAMP}" \
  --assessment-id "${AUDIT_ASSESSMENT_ID}" \
  --output json > "${OUT}/32-auditmanager-report-job.json" \
  || echo "WARN: Audit Manager report job not created (check report destination settings)"

# 5. CloudTrail Lake: who touched the DPIA table and register approvals (last 90 days)
QUERY_ID="$(aws cloudtrail start-query \
  --query-statement "SELECT eventTime, userIdentity.arn, eventName, awsRegion
    FROM ${EVENT_DATA_STORE_ID}
    WHERE eventSource = 'dynamodb.amazonaws.com'
      AND eventTime > '$(date -u -d '90 days ago' +%Y-%m-%d)'
    ORDER BY eventTime DESC LIMIT 500" \
  --query QueryId --output text)"
echo "CloudTrail Lake query: ${QUERY_ID}"
for _ in $(seq 1 30); do
  STATUS="$(aws cloudtrail describe-query --query-id "${QUERY_ID}" --query QueryStatus --output text)"
  [[ "${STATUS}" == "FINISHED" ]] && break
  [[ "${STATUS}" == "FAILED" || "${STATUS}" == "CANCELLED" || "${STATUS}" == "TIMED_OUT" ]] && {
    echo "Query ended with ${STATUS}" >&2; break; }
  sleep 5
done
aws cloudtrail get-query-results --query-id "${QUERY_ID}" --output json \
  > "${OUT}/40-cloudtrail-lake-dynamodb-activity.json" || true

# 6. SageMaker: model cards and monitoring schedules
aws sagemaker list-model-cards --output json > "${OUT}/50-sagemaker-model-cards.json"
aws sagemaker list-monitoring-schedules --output json > "${OUT}/51-sagemaker-monitoring-schedules.json"

# 7. Bedrock guardrails
aws bedrock list-guardrails --output json > "${OUT}/60-bedrock-guardrails.json"

# 8. Hash manifest, then upload to the evidence bucket (Object Lock applies on write)
( cd "${OUT}" && sha256sum ./*.json > MANIFEST.sha256 )
aws s3 cp "${OUT}" "s3://${EVIDENCE_BUCKET}/exports/${STAMP}/" --recursive --only-show-errors
echo "Uploaded bundle to s3://${EVIDENCE_BUCKET}/exports/${STAMP}/"
