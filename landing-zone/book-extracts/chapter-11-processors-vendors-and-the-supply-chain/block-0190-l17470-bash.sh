#!/usr/bin/env bash
# Chapter 11 - CLI snippets. Run from a shell with read-only audit credentials.
# Prerequisites: AWS CLI v2, jq. Nothing below hardcodes account IDs, ARNs or keys.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"          # primary region (Mumbai)
export AWS_DR_REGION="${AWS_DR_REGION:-ap-south-2}"    # DR region (Hyderabad)
# Comma-separated list of account IDs you own or have vetted (your AWS Organization members).
: "${TRUSTED_ACCOUNT_IDS:?Set TRUSTED_ACCOUNT_IDS to a comma-separated list of your own account IDs}"

echo "== 1. IAM roles that trust principals outside your trusted account list =="
aws iam list-roles --output json | jq -r --arg trusted "$TRUSTED_ACCOUNT_IDS" '
  ($trusted | split(",")) as $ok
  | .Roles[]
  | . as $r
  | [ $r.AssumeRolePolicyDocument.Statement
      | (if type == "array" then . else [.] end)[]
      | select(.Effect == "Allow")
      | (.Principal
         | if type == "string" then [.]
           else ((.AWS // []) | if type == "array" then . else [.] end) end)[]
      | ((capture("(?<a>[0-9]{12})") | .a) // .)
    ]
  | unique
  | map(select(. as $p | ($ok | any(. == $p)) | not))
  | select(length > 0)
  | "\($r.RoleName)\t\(join(","))"'

echo "== 2. Federated third-party trust (SAML / OIDC providers) =="
aws iam list-saml-providers --query 'SAMLProviderList[].Arn' --output text
aws iam list-open-id-connect-providers --query 'OpenIDConnectProviderList[].Arn' --output text

echo "== 3. Active external-access findings (IAM Access Analyzer) =="
: "${ANALYZER_ARN:?Set ANALYZER_ARN to your organization analyzer ARN}"
aws accessanalyzer list-findings-v2 --analyzer-arn "$ANALYZER_ARN" \
  --filter '{"status":{"eq":["ACTIVE"]}}' \
  --query 'findings[].[resourceType,resource,resourceOwnerAccount,status]' --output table

echo "== 4. VPC endpoints that connect to vendor (non-AWS) PrivateLink services =="
aws ec2 describe-vpc-endpoints \
  --query "VpcEndpoints[?!starts_with(ServiceName,'com.amazonaws.')].[VpcEndpointId,ServiceName,State,VpcId]" \
  --output table

echo "== 5. Vendor secrets and rotation status =="
aws secretsmanager list-secrets \
  --filters Key=name,Values=vendor/ \
  --query 'SecretList[].[Name,RotationEnabled,LastRotatedDate,LastAccessedDate]' --output table

echo "== 6. Non-compliant Config rules (rotation, encryption, public access) =="
aws configservice describe-compliance-by-config-rule --compliance-types NON_COMPLIANT \
  --query 'ComplianceByConfigRules[].ConfigRuleName' --output text

echo "== 7. Marketplace / third-party spend (CUR definitions; query the data in Athena) =="
aws cur describe-report-definitions --region us-east-1 \
  --query 'ReportDefinitions[].[ReportName,S3Bucket,TimeUnit]' --output table
# Athena (run against your CUR table) to surface unregistered Marketplace vendors:
#   SELECT product_product_name, SUM(line_item_unblended_cost) AS cost
#   FROM   ${CUR_DATABASE}.${CUR_TABLE}
#   WHERE  bill_billing_entity = 'AWS Marketplace'
#     AND  year = '2026'
#   GROUP  BY 1 ORDER BY 2 DESC;

echo "== 8. AWS Artifact reports available to this account (verify CLI support) =="
aws artifact list-reports --region us-east-1 \
  --query 'reports[].[id,name,version]' --output table

echo "== 9. Store a vendor API key without writing it to shell history =="
cat <<'USAGE'
read -rs VENDOR_API_KEY && export VENDOR_API_KEY
aws secretsmanager create-secret \
  --name "vendor/${VENDOR_ID}/api-key" \
  --description "API key for ${VENDOR_NAME}" \
  --secret-string "$VENDOR_API_KEY" \
  --kms-key-id "${SECRETS_KMS_KEY_ID}" \
  --tags Key=vendor_id,Value="${VENDOR_ID}" Key=tier,Value="${VENDOR_TIER}" Key=owner,Value="${BUSINESS_OWNER}"
unset VENDOR_API_KEY
USAGE

echo "== 10. Create an interface endpoint to a vendor's PrivateLink service =="
cat <<'USAGE'
aws ec2 create-vpc-endpoint \
  --vpc-endpoint-type Interface \
  --vpc-id "${VPC_ID}" \
  --service-name "${VENDOR_ENDPOINT_SERVICE_NAME}" \
  --subnet-ids ${PRIVATE_SUBNET_IDS} \
  --security-group-ids "${VENDOR_SG_ID}" \
  --tag-specifications 'ResourceType=vpc-endpoint,Tags=[{Key=vendor_id,Value='"${VENDOR_ID}"'}]'
USAGE
