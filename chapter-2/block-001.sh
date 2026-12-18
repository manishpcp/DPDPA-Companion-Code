#!/usr/bin/env bash
# Prerequisites: AWS CLI v2, credentials supplied by your normal mechanism
# (SSO profile, assumed role, or environment variables). Nothing is hardcoded.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"          # Mumbai; ap-south-2 is Hyderabad
export AWS_DEFAULT_REGION="$AWS_REGION"
export REPORT_BUCKET="${REPORT_BUCKET:?Set REPORT_BUCKET to your evidence bucket name}"

# --- 1. Discover the organisation root and enable the policy types ---------
ROOT_ID="$(aws organizations list-roots --query 'Roots[0].Id' --output text)"
echo "Organization root: ${ROOT_ID}"

aws organizations enable-policy-type \
  --root-id "${ROOT_ID}" --policy-type TAG_POLICY || true
aws organizations enable-policy-type \
  --root-id "${ROOT_ID}" --policy-type SERVICE_CONTROL_POLICY || true

# --- 2. Create and attach the tag policy (JSON saved as tag-policy.json) ----
POLICY_ID="$(aws organizations create-policy \
  --name dpdpa-role-tag-policy \
  --description "Standard dp_* tags for DPDPA role, purpose and data-class mapping" \
  --type TAG_POLICY \
  --content file://tag-policy.json \
  --query 'Policy.PolicySummary.Id' --output text)"

# Attach to the root, or to an OU by setting TARGET_ID to the OU id.
TARGET_ID="${TARGET_ID:-$ROOT_ID}"
aws organizations attach-policy --policy-id "${POLICY_ID}" --target-id "${TARGET_ID}"

# --- 3. See what an individual account actually inherits ------------------
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
aws organizations describe-effective-policy \
  --policy-type TAG_POLICY --target-id "${ACCOUNT_ID}"

# --- 4. Audit: tagged resources that lack dp_role --------------------------
# NOTE: the Tagging API returns resources that have, or previously had, tags.
# Resources that were never tagged may not appear. Use step 5 for completeness.
aws resourcegroupstaggingapi get-resources \
  --region "${AWS_REGION}" \
  --query 'ResourceTagMappingList[?length(Tags[?Key==`dp_role`])==`0`].ResourceARN' \
  --output text

# --- 5. Complete inventory from AWS Config (requires a configuration recorder)
aws configservice select-resource-config \
  --region "${AWS_REGION}" \
  --expression "SELECT resourceId, resourceType, awsRegion, tags WHERE resourceType IN ('AWS::EC2::Instance','AWS::S3::Bucket','AWS::RDS::DBInstance','AWS::DynamoDB::Table')" \
  --output json > config-inventory.json

# --- 6. Tag compliance summary by region and resource type ----------------
aws resourcegroupstaggingapi get-compliance-summary \
  --group-by REGION RESOURCE_TYPE \
  --region "${AWS_REGION}"

# --- 7. Organisation-wide tag compliance report to S3 ---------------------
aws resourcegroupstaggingapi start-report-creation \
  --s3-bucket "${REPORT_BUCKET}" --region "${AWS_REGION}"
aws resourcegroupstaggingapi describe-report-creation --region "${AWS_REGION}"

# --- 8. Bulk-tag a batch of resources (ARNs listed one per line in arns.txt) -
mapfile -t ARNS < arns.txt
aws resourcegroupstaggingapi tag-resources \
  --resource-arn-list "${ARNS[@]}" \
  --tags dp_role=processor,dp_data_class=personal_basic,dp_principal=customer \
  --region "${AWS_REGION}"
