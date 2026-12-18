#!/usr/bin/env bash
# DPDPA programme rails preflight. Prints PASS or FAIL per check.
# Requires AWS CLI v2. Credentials come from your normal mechanism (SSO, profile, role).
set -uo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"            # Mumbai; ap-south-2 is Hyderabad
export AWS_DEFAULT_REGION="${AWS_REGION}"
EVIDENCE_BUCKET="${EVIDENCE_BUCKET:?Set EVIDENCE_BUCKET to the programme evidence bucket name}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"

pass=0
fail=0

check() {
  local label="$1"; shift
  local out
  if out="$("$@" 2>&1)" && [[ -n "${out//[[:space:]]/}" && "${out}" != "None" && "${out}" != "[]" ]]; then
    printf 'PASS  %s\n' "${label}"
    pass=$((pass + 1))
  else
    printf 'FAIL  %s\n' "${label}"
    fail=$((fail + 1))
  fi
}

echo "== Governance rails (run in the management account) =="
check "Organization has all features enabled" \
  aws organizations describe-organization --query 'Organization.FeatureSet' --output text
check "Service access enabled for Config" \
  aws organizations list-aws-service-access-for-organization \
    --query 'EnabledServicePrincipals[?ServicePrincipal==`config.amazonaws.com`].ServicePrincipal' --output text
check "Service access enabled for Security Hub" \
  aws organizations list-aws-service-access-for-organization \
    --query 'EnabledServicePrincipals[?ServicePrincipal==`securityhub.amazonaws.com`].ServicePrincipal' --output text
check "Control Tower landing zone exists" \
  aws controltower list-landing-zones --query 'landingZones[].arn' --output text
check "Security Hub delegated administrator set" \
  aws securityhub list-organization-admin-accounts --query 'AdminAccounts[].AccountId' --output text
check "Organization CloudTrail with log file validation" \
  aws cloudtrail describe-trails --include-shadow-trails \
    --query 'trailList[?IsOrganizationTrail==`true` && LogFileValidationEnabled==`true`].Name' --output text

echo "== Detective rails (run in the security/audit account) =="
check "Config recorder is recording" \
  aws configservice describe-configuration-recorder-status \
    --query 'ConfigurationRecordersStatus[?recording==`true`].name' --output text
check "Security Hub standards enabled" \
  aws securityhub get-enabled-standards --query 'StandardsSubscriptions[].StandardsArn' --output text
check "GuardDuty detector present" \
  aws guardduty list-detectors --query 'DetectorIds' --output text
check "Macie enabled" \
  aws macie2 get-macie-session --query 'status' --output text

echo "== Evidence and reporting rails (run in the programme account) =="
check "Evidence bucket has Object Lock enabled" \
  aws s3api get-object-lock-configuration --bucket "${EVIDENCE_BUCKET}" \
    --query 'ObjectLockConfiguration.ObjectLockEnabled' --output text
check "Evidence bucket versioning enabled" \
  aws s3api get-bucket-versioning --bucket "${EVIDENCE_BUCKET}" --query 'Status' --output text
check "Audit Manager active" \
  aws auditmanager get-account-status --query 'status' --output text
check "Budget exists in programme account" \
  aws budgets describe-budgets --account-id "${ACCOUNT_ID}" --query 'Budgets[].BudgetName' --output text

echo
echo "Summary: ${pass} passed, ${fail} failed"
echo "Critical findings (first page, security/audit account only):"
aws securityhub get-findings \
  --filters '{"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' \
  --max-items 100 --query 'Findings[].Id' --output text 2>/dev/null | wc -w

[[ "${fail}" -eq 0 ]]
