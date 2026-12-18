#!/usr/bin/env bash
set -euo pipefail

# ---------- Environment (nothing sensitive is hardcoded) ----------
export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="$AWS_REGION"
export REGISTER_TABLE="$(terraform -chdir=example output -raw register_table)"
export EVIDENCE_BUCKET="$(terraform -chdir=example output -raw evidence_bucket)"
export SCRIPT="modules/exemption-register/src/exemption_register.py"
: "${CASE_BUCKET:?Set CASE_BUCKET to the investigation bucket name}"
: "${INVESTIGATOR_ROLE_ARN:?Set INVESTIGATOR_ROLE_ARN}"
: "${LF_DATABASE:?Set LF_DATABASE}" "${LF_TABLE:?Set LF_TABLE}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"

# ---------- 1. Register an exemption (validated: fails closed) ----------
EXPIRY="$(date -u -d '+120 days' +%F)"          # GNU date (Linux / CloudShell)
python3 "$SCRIPT" add \
  --basis "S17(1)(c)" \
  --activity "Collusion-ring investigation FR-2027-014" \
  --owner "head-of-trust-and-safety" \
  --approver "head-of-privacy" \
  --counsel-ref "MEMO-2027-031" \
  --expiry "$EXPIRY" \
  --stores "arn:aws:s3:::${CASE_BUCKET}" \
  --disapplied "S5 notice" "S6 consent" "S11-S14 rights for case material" \
  | tee /tmp/entry.json
EX_ID="$(jq -r '.exemption_id' /tmp/entry.json)"

# ---------- 2. Attach the reliance memo to the locked evidence bucket ----------
aws s3api put-object \
  --bucket "$EVIDENCE_BUCKET" \
  --key "memos/${EX_ID}.pdf" \
  --body "./reliance-memo.pdf" \
  --object-lock-legal-hold-status ON \
  --server-side-encryption aws:kms >/dev/null

# ---------- 3. Tag the store WITHOUT clobbering existing tags ----------
# put-bucket-tagging replaces the whole tag set, so merge first.
if ! EXISTING="$(aws s3api get-bucket-tagging --bucket "$CASE_BUCKET" \
    --query 'TagSet' --output json 2>&1)"; then
  if [[ "$EXISTING" == *"(NoSuchTagSet)"* ]]; then
    EXISTING='[]'
  else
    printf '%s\n' "$EXISTING" >&2
    exit 1
  fi
fi
MERGED="$(echo "$EXISTING" | jq --arg id "$EX_ID" '
  [ .[] | select(.Key != "dpdp:exemption-flag" and .Key != "dpdp:exemption-id") ]
  + [ {"Key":"dpdp:exemption-flag","Value":"registered"},
      {"Key":"dpdp:exemption-id","Value":$id} ]')"
aws s3api put-bucket-tagging --bucket "$CASE_BUCKET" \
  --tagging "{\"TagSet\": ${MERGED}}"

# DynamoDB / RDS tagging is additive:
# aws dynamodb tag-resource --resource-arn "$TABLE_ARN" \
#   --tags Key=dpdp:exemption-flag,Value=registered Key=dpdp:exemption-id,Value="$EX_ID"

# ---------- 4. Inventory every registered store ----------
aws resourcegroupstaggingapi get-resources \
  --tag-filters Key=dpdp:exemption-flag,Values=registered \
  --query 'ResourceTagMappingList[].[ResourceARN, Tags[?Key==`dpdp:exemption-id`] | [0].Value]' \
  --output table

# ---------- 5. Config: which stores have not declared a flag? ----------
aws configservice get-compliance-details-by-config-rule \
  --config-rule-name "kiranakart-exemption-flag-declared" \
  --compliance-types NON_COMPLIANT \
  --query 'EvaluationResults[].EvaluationResultIdentifier.EvaluationResultQualifier.[ResourceType,ResourceId]' \
  --output table

# ---------- 6. Entries expiring in the next 30 days ----------
CUTOFF="$(date -u -d '+30 days' +%F)"
aws dynamodb query \
  --table-name "$REGISTER_TABLE" \
  --index-name status-expiry-index \
  --key-condition-expression '#s = :a AND expiry_date <= :d' \
  --expression-attribute-names '{"#s":"status"}' \
  --expression-attribute-values "{\":a\":{\"S\":\"active\"},\":d\":{\"S\":\"${CUTOFF}\"}}" \
  --query 'Items[].[exemption_id.S, basis.S, expiry_date.S]' --output table

# ---------- 7. Lake Formation: row and column limits for an investigator ----------
cat > /tmp/lf-filter.json <<EOF
{
  "TableCatalogId": "${ACCOUNT_ID}",
  "DatabaseName": "${LF_DATABASE}",
  "TableName": "${LF_TABLE}",
  "Name": "case_fr_2027_014_filter",
  "RowFilter": { "FilterExpression": "case_id = 'FR-2027-014'" },
  "ColumnNames": ["employee_ref", "store_id", "shift_date", "attendance_event", "device_ref"]
}
EOF
aws lakeformation create-data-cells-filter --table-data file:///tmp/lf-filter.json

aws lakeformation grant-permissions \
  --principal "DataLakePrincipalIdentifier=${INVESTIGATOR_ROLE_ARN}" \
  --resource "{\"DataCellsFilter\":{\"TableCatalogId\":\"${ACCOUNT_ID}\",\"DatabaseName\":\"${LF_DATABASE}\",\"TableName\":\"${LF_TABLE}\",\"Name\":\"case_fr_2027_014_filter\"}}" \
  --permissions SELECT

# ---------- 8. Clean Rooms: research collaboration skeleton ----------
# Flag names can differ by CLI version; confirm with: aws cleanrooms create-collaboration help
: "${RESEARCH_ACCOUNT_ID:?Set RESEARCH_ACCOUNT_ID to the partner AWS account ID}"
aws cleanrooms create-collaboration \
  --name "staples-pincode-study" \
  --description "Aggregate-only analysis under Rule 16; no individual decisions" \
  --creator-display-name "KiranaKart" \
  --creator-member-abilities CAN_RECEIVE_RESULTS \
  --members "[{\"accountId\":\"${RESEARCH_ACCOUNT_ID}\",\"memberAbilities\":[\"CAN_QUERY\"],\"displayName\":\"University team\"}]" \
  --query-log-status ENABLED

# Include customer_ref in the configured table's allowed columns.
# Enforce a minimum of 100 distinct customers per result row.
cat > /tmp/aggregation-rule.json <<'EOF'
{
  "v1": {
    "aggregation": {
      "aggregateColumns": [ { "columnNames": ["basket_value"], "function": "SUM" } ],
      "joinColumns": ["pincode"],
      "dimensionColumns": ["category"],
      "scalarFunctions": ["TRUNC"],
      "outputConstraints": [
        { "columnName": "customer_ref", "minimum": 100, "type": "COUNT_DISTINCT" }
      ]
    }
  }
}
EOF
# aws cleanrooms create-configured-table-analysis-rule \
#   --configured-table-identifier "$CONFIGURED_TABLE_ID" \
#   --analysis-rule-type AGGREGATION \
#   --analysis-rule-policy "file:///tmp/aggregation-rule.json"

# ---------- 9. Run the checker locally (exit 1 if anything needs attention) ----------
python3 "$SCRIPT" check --notify || echo "Findings reported; see output above."

# ---------- 10. Negative test (do this in every environment) ----------
# Assume the investigator role for case A, then try to read an object tagged for case B.
# The call must fail with AccessDenied. Record the result as evidence.
