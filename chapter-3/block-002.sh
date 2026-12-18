#!/usr/bin/env bash
# kk-auditmanager-check.sh - list Audit Manager and Config state for the register.
set -uo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="${AWS_REGION}"

echo "== Audit Manager account status =="
aws auditmanager get-account-status --query 'status' --output text \
  || echo "Audit Manager not reachable or not available in ${AWS_REGION}."

echo "== Custom frameworks =="
aws auditmanager list-assessment-frameworks --framework-type Custom \
  --query 'frameworkMetadataList[].{Id:id,Name:name,Controls:controlsCount,Sets:controlSetsCount}' \
  --output table

echo "== Custom controls (first page) =="
aws auditmanager list-controls --control-type Custom --max-results 100 \
  --query 'controlMetadataList[].{Id:id,Name:name}' --output table

echo "== Assessments =="
aws auditmanager list-assessments \
  --query 'assessmentMetadata[].{Id:id,Name:name,Status:status,Framework:complianceType,Updated:lastUpdated}' \
  --output table

if [ -n "${KK_ASSESSMENT_ID:-}" ]; then
  echo "== Assessment detail =="
  aws auditmanager get-assessment --assessment-id "${KK_ASSESSMENT_ID}" \
    --query 'assessment.{Name:metadata.name,Status:metadata.status,Framework:framework.metadata.name}' \
    --output table

  echo "== Evidence folders (first 50) =="
  aws auditmanager get-evidence-folders-by-assessment \
    --assessment-id "${KK_ASSESSMENT_ID}" --max-results 50 \
    --query 'evidenceFolders[].{Control:controlName,Date:date,Total:totalEvidence,Issues:evidenceByTypeComplianceCheckIssuesCount}' \
    --output table
else
  echo "NOTE: set KK_ASSESSMENT_ID to inspect a specific assessment."
fi

if [ -n "${KK_CONFORMANCE_PACK:-}" ]; then
  echo "== Conformance pack compliance summary =="
  aws configservice get-conformance-pack-compliance-summary \
    --conformance-pack-names "${KK_CONFORMANCE_PACK}" --output table

  echo "== Non-compliant rules in the pack =="
  aws configservice describe-conformance-pack-compliance \
    --conformance-pack-name "${KK_CONFORMANCE_PACK}" \
    --filters ComplianceType=NON_COMPLIANT \
    --query 'ConformancePackRuleComplianceList[].ConfigRuleName' --output text
fi

# WRITE ACTION (commented out by default): generate an assessment report into the configured S3 destination.
# aws auditmanager create-assessment-report \
#   --name "kk-register-$(date +%Y%m%d)" \
#   --assessment-id "${KK_ASSESSMENT_ID}"
