#!/usr/bin/env bash
# Prereqs: AWS CLI v2, jq, zip, GNU date (on macOS use gdate), python3 with boto3.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"          # or ap-south-2
: "${NAME_PREFIX:=kk-gov}"

# 1. Apply the module in 6(b) and capture outputs.
terraform -chdir=governance init
terraform -chdir=governance apply -var="aws_region=${AWS_REGION}" -var="name_prefix=${NAME_PREFIX}"
tf() { terraform -chdir=governance output -raw "$1"; }
export REPO_BUCKET="$(tf repo_bucket)"
export EVIDENCE_BUCKET="$REPO_BUCKET"
export POLICY_TABLE="$(tf policy_table)"
export ATTEST_TABLE="$(tf attestation_table)"
export TRAINING_TABLE="$(tf training_table)"
export REQUIREMENTS_TABLE="$(tf requirements_table)"
export APPROVAL_DOC="$(tf approval_document)"
export APPROVAL_ROLE_ARN="$(tf approval_role_arn)"
# From IAM Identity Center:
export IDENTITY_STORE_ID="$(aws sso-admin list-instances --query 'Instances[0].IdentityStoreId' --output text)"
export SSO_INSTANCE_ARN="$(aws sso-admin list-instances --query 'Instances[0].InstanceArn' --output text)"

# 2. Verify the repository is locked and versioned.
aws s3api get-object-lock-configuration --bucket "$REPO_BUCKET"
aws s3api get-bucket-versioning --bucket "$REPO_BUCKET"

# 3. Upload a policy version (Object Lock default retention applies).
echo "# Retention and Erasure Policy v3.1 (example)" > /tmp/ret-policy-3.1.md
aws s3api put-object --bucket "$REPO_BUCKET" \
  --key "policies/RET-001/3.1/RET-001-v3.1.md" --body /tmp/ret-policy-3.1.md

# 4. Register and approve through the Automation document.
aws dynamodb put-item --table-name "$POLICY_TABLE" --item '{
  "policy_id": {"S": "RET-001"}, "version": {"S": "3.1"},
  "title": {"S": "Retention and Erasure Policy"}, "owner": {"S": "DPO"},
  "status": {"S": "draft"}, "next_review": {"S": "2027-12-01"},
  "material_change": {"BOOL": true}}'
aws ssm start-automation-execution --document-name "$APPROVAL_DOC" --parameters '{
  "AutomationAssumeRole": ["'"$APPROVAL_ROLE_ARN"'"],
  "PolicyId": ["RET-001"], "Version": ["3.1"],
  "Approver": ["dpo@example.invalid"], "EffectiveDate": ["2026-12-15"]}'

# 5. Seed a role requirement and one user's records (use real Identity Center IDs).
aws dynamodb put-item --table-name "$REQUIREMENTS_TABLE" --item '{
  "role_group": {"S": "privacy-all-staff"},
  "policies": {"L": [{"S": "RET-001"}]},
  "courses": {"L": [{"S": "PRIV-BASICS"}]}}'
USER_ID="$(aws identitystore list-users --identity-store-id "$IDENTITY_STORE_ID" \
  --query 'Users[0].UserId' --output text)"
aws dynamodb put-item --table-name "$ATTEST_TABLE" --item '{
  "user_id": {"S": "'"$USER_ID"'"}, "policy_key": {"S": "RET-001#3.1"},
  "attested_at": {"S": "2026-12-16T09:30:00Z"}}'
aws dynamodb put-item --table-name "$TRAINING_TABLE" --item '{
  "user_id": {"S": "'"$USER_ID"'"}, "course_id": {"S": "PRIV-BASICS"},
  "completed_at": {"S": "2026-11-20T12:00:00Z"}}'

# 6. Run the attestation and training report (see 6(c)).
python3 governance_report.py --fail-under 90 || echo "report completed below threshold (exit $?)"

# 7. Evidence bundle: configuration and inventory exports.
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"; OUT="/tmp/evidence-$STAMP"; mkdir -p "$OUT"
aws s3api list-object-versions --bucket "$REPO_BUCKET" --prefix policies/ \
  --query 'Versions[].{Key:Key,VersionId:VersionId,Modified:LastModified,Latest:IsLatest}' \
  > "$OUT/policy-versions.json"
aws s3api get-object-lock-configuration --bucket "$REPO_BUCKET" > "$OUT/object-lock.json"
aws dynamodb scan --table-name "$POLICY_TABLE" --output json > "$OUT/policy-register.json"
aws sso-admin list-permission-sets --instance-arn "$SSO_INSTANCE_ARN" > "$OUT/permission-sets.json"
aws identitystore list-groups --identity-store-id "$IDENTITY_STORE_ID" > "$OUT/groups.json"
if [ -n "${CT_TARGET_OU_ARN:-}" ]; then
  aws controltower list-enabled-controls --target-identifier "$CT_TARGET_OU_ARN" \
    > "$OUT/controltower-controls.json"
fi
if [ -n "${SC_PORTFOLIO_ID:-}" ]; then
  aws servicecatalog search-products-as-admin --portfolio-id "$SC_PORTFOLIO_ID" \
    > "$OUT/service-catalog-products.json"
fi
( cd "$OUT" && sha256sum ./*.json > SHA256SUMS )
zip -j "/tmp/governance-evidence-$STAMP.zip" "$OUT"/*

# 8. Store the bundle with retention (GNU date syntax).
KEY="evidence/bundles/governance-evidence-$STAMP.zip"
aws s3api put-object --bucket "$EVIDENCE_BUCKET" --key "$KEY" \
  --body "/tmp/governance-evidence-$STAMP.zip" \
  --object-lock-mode GOVERNANCE \
  --object-lock-retain-until-date "$(date -u -d '+7 years' +%Y-%m-%dT%H:%M:%SZ)"
aws s3api get-object-retention --bucket "$EVIDENCE_BUCKET" --key "$KEY"

# 9. Audit Manager: attach the bundle as manual evidence and produce a report.
#    Requires an existing assessment; set the IDs from `aws auditmanager list-assessments`.
if [ -n "${AM_ASSESSMENT_ID:-}" ]; then
  aws auditmanager update-settings \
    --default-assessment-reports-destination "destinationType=S3,destination=s3://${EVIDENCE_BUCKET}/auditmanager-reports"
  aws auditmanager batch-import-evidence-to-assessment-control \
    --assessment-id "$AM_ASSESSMENT_ID" --control-set-id "$AM_CONTROL_SET_ID" \
    --control-id "$AM_CONTROL_ID" --manual-evidence "s3ResourcePath=s3://${EVIDENCE_BUCKET}/${KEY}"
  aws auditmanager create-assessment-report --name "governance-$STAMP" \
    --assessment-id "$AM_ASSESSMENT_ID"
  aws auditmanager list-assessment-reports
fi

# 10. Negative tests: locked objects must resist deletion.
VID="$(aws s3api list-object-versions --bucket "$REPO_BUCKET" \
  --prefix policies/RET-001/3.1/ --query 'Versions[0].VersionId' --output text)"
aws s3api delete-object --bucket "$REPO_BUCKET" --key "policies/RET-001/3.1/RET-001-v3.1.md" \
  --version-id "$VID" && echo "UNEXPECTED: delete succeeded" || echo "delete blocked as expected"
