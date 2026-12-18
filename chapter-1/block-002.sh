#!/usr/bin/env bash
# kk-env-check.sh - read-only readiness probes. Requires AWS CLI v2.
set -uo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="${AWS_REGION}"
export KK_ENVIRONMENT="${KK_ENVIRONMENT:-sandbox}"

echo "== CLI version =="
aws --version

echo "== Caller identity =="
aws sts get-caller-identity --output table

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"

echo "== Indian regions: opt-in status =="
aws ec2 describe-regions --all-regions \
  --query "Regions[?RegionName=='ap-south-1' || RegionName=='ap-south-2'].[RegionName,OptInStatus]" \
  --output table

echo "== Organization (management or delegated accounts only) =="
aws organizations describe-organization \
  --query 'Organization.{Id:Id,FeatureSet:FeatureSet}' --output table \
  || echo "Not available from this account (expected in member accounts)."

echo "== CloudTrail trails =="
aws cloudtrail describe-trails --include-shadow-trails \
  --query 'trailList[].{Name:Name,MultiRegion:IsMultiRegionTrail,Validation:LogFileValidationEnabled,Org:IsOrganizationTrail,KMS:KmsKeyId}' \
  --output table

echo "== AWS Config recorder status =="
aws configservice describe-configuration-recorder-status \
  --query 'ConfigurationRecordersStatus[].{Name:name,Recording:recording,LastStatus:lastStatus}' \
  --output table

echo "== Security Hub =="
aws securityhub describe-hub --query '{Subscribed:SubscribedAt,AutoEnable:AutoEnableControls}' \
  --output table || echo "Security Hub not enabled in ${AWS_REGION}."

echo "== Macie =="
aws macie2 get-macie-session --query '{Status:status,FindingFreq:findingPublishingFrequency}' \
  --output table || echo "Macie not enabled in ${AWS_REGION}."

echo "== S3 account-level public access block =="
aws s3control get-public-access-block --account-id "${ACCOUNT_ID}" \
  --query 'PublicAccessBlockConfiguration' --output table \
  || echo "No account-level public access block configured."

echo "== Bedrock: text models visible in ${AWS_REGION} =="
aws bedrock list-foundation-models --by-output-modality TEXT \
  --query 'modelSummaries[].modelId' --output text \
  || echo "Bedrock not reachable or not permitted."

if [ -z "${KK_BEDROCK_MODEL_ID:-}" ]; then
  echo "NOTE: KK_BEDROCK_MODEL_ID is not set; AI-assisted steps in Section 7 will be skipped."
fi
