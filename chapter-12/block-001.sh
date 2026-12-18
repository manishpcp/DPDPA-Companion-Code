#!/usr/bin/env bash
# Prereqs: AWS CLI v2, jq, curl, terraform >= 1.5, python3 with boto3.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"          # or ap-south-2
export SES_FROM_ADDRESS="${SES_FROM_ADDRESS:?set a sender you control}"
export TEST_EMAIL="${TEST_EMAIL:?set an inbox you control}"
export ALERT_EMAIL="${ALERT_EMAIL:?set a monitored alias}"

# 1. Deploy the module (see 6(b)); outputs feed the variables below.
terraform -chdir=rights-portal init
terraform -chdir=rights-portal apply \
  -var="aws_region=${AWS_REGION}" \
  -var="ses_from_address=${SES_FROM_ADDRESS}" \
  -var="alert_email=${ALERT_EMAIL}" \
  -var="enable_test_auth=true"

tf() { terraform -chdir=rights-portal output -raw "$1"; }
export API_ENDPOINT="$(tf api_endpoint)"
export REQUESTS_TABLE="$(tf requests_table)"
export REGISTRY_TABLE="$(tf registry_table)"
export IDENTITY_TABLE="$(tf identity_table)"
export PACK_BUCKET="$(tf pack_bucket)"
export STATE_MACHINE_ARN="$(tf state_machine_arn)"
export HMAC_SECRET_ID="$(tf hmac_secret_id)"
export WORKER_FUNCTION="$(tf worker_function_name)"
export USER_POOL_ID="$(tf user_pool_id)"
export CLIENT_ID="$(tf client_id)"

# 2. Sender identity (SES sandbox: also verify TEST_EMAIL as a recipient).
aws sesv2 create-email-identity --email-identity "$SES_FROM_ADDRESS" || true
aws sesv2 create-email-identity --email-identity "$TEST_EMAIL" || true
# Click the verification links, then:
aws sesv2 get-email-identity --email-identity "$SES_FROM_ADDRESS" \
  --query VerifiedForSendingStatus

# 3. HMAC key for identifier hashing. Rotating it later requires re-hashing
#    the identity index, so treat it as a long-lived secret.
aws secretsmanager put-secret-value \
  --secret-id "$HMAC_SECRET_ID" \
  --secret-string "$(openssl rand -base64 48)"

# 4. Seed the system registry (DynamoDB JSON). ORDERS_TABLE is your
#    customer-order table whose partition key is customer_id.
: "${ORDERS_TABLE:?set the orders table name}"
cat > /tmp/registry-orders.json <<EOF
{
  "system_id": {"S": "orders"},
  "kind": {"S": "dynamodb"},
  "display_name": {"S": "Orders and delivery"},
  "purpose": {"S": "Fulfilling your orders"},
  "operations": {"L": [{"S": "access"}, {"S": "correction"}, {"S": "erasure"}]},
  "table_name": {"S": "${ORDERS_TABLE}"},
  "key_attr": {"S": "customer_id"},
  "key_names": {"L": [{"S": "customer_id"}, {"S": "order_id"}]},
  "correctable_fields": {"L": [{"S": "delivery_name"}, {"S": "delivery_phone"}]},
  "recipients": {"L": [{"M": {
    "name": {"S": "Delivery partner (processor)"},
    "data_categories": {"S": "name, address, phone"}}}]}
}
EOF
aws dynamodb put-item --table-name "$REGISTRY_TABLE" --item file:///tmp/registry-orders.json

cat > /tmp/registry-ledger.json <<'EOF'
{
  "system_id": {"S": "payments-ledger"},
  "kind": {"S": "manual"},
  "display_name": {"S": "Payments ledger"},
  "purpose": {"S": "Processing payments and statutory record-keeping"},
  "operations": {"L": [{"S": "access"}, {"S": "erasure"}]},
  "owner_email": {"S": "payments-owner@example.invalid"},
  "legal_retention": {"M": {
    "reason_code": {"S": "R02"},
    "basis": {"S": "Statutory record-keeping for payments (confirm applicable law with Legal)"}}}
}
EOF
aws dynamodb put-item --table-name "$REGISTRY_TABLE" --item file:///tmp/registry-ledger.json

# 5. Seed the identity index for the test subject (one account) and for the
#    shared-device subject (flagged).
export PYTHONPATH="rights-portal/lambda_src"   # needs boto3, AWS_REGION and HMAC_SECRET_ID set
HASH_OK="$(python3 -c 'import rights_worker as w; print(w.digest("'"$TEST_EMAIL"'"))')"
aws dynamodb put-item --table-name "$IDENTITY_TABLE" --item '{
  "identifier_hash": {"S": "'"$HASH_OK"'"},
  "customer_ids": {"L": [{"S": "cust_test_001"}]},
  "shared_device": {"BOOL": false}}'
# For the shared-device test, set "shared_device": {"BOOL": true} instead.

# 6. Submit a signed-out access request.
curl -sS -X POST "$API_ENDPOINT/public/requests" \
  -H 'content-type: application/json' \
  -d '{"request_type":"access","identifier":"'"$TEST_EMAIL"'","details":"Please send my data"}'
# The public route returns no request id by design; fetch it from the table in test:
RID="$(aws dynamodb query --table-name "$REQUESTS_TABLE" --index-name by_subject \
  --key-condition-expression 'subject_key = :s' \
  --expression-attribute-values '{":s":{"S":"'"$HASH_OK"'"}}' \
  --no-scan-index-forward --max-items 1 --query 'Items[0].request_id.S' --output text)"

# 7. Submit the OTP from the inbox.
read -r -p "OTP: " OTP
curl -sS -X POST "$API_ENDPOINT/public/requests/$RID/verify" \
  -H 'content-type: application/json' -d '{"code":"'"$OTP"'"}'

# 8. Watch the workflow.
aws stepfunctions list-executions --state-machine-arn "$STATE_MACHINE_ARN" --max-items 3
aws dynamodb get-item --table-name "$REQUESTS_TABLE" \
  --key '{"request_id":{"S":"'"$RID"'"}}' \
  --projection-expression 'request_type,#s,outcome,due_at,pack_key' \
  --expression-attribute-names '{"#s":"status"}'

# 9. Reviewer completes a human step (identity or case review).
TOKEN="$(aws dynamodb get-item --table-name "$REQUESTS_TABLE" \
  --key '{"request_id":{"S":"'"$RID"'"}}' \
  --query 'Item.review_token.S' --output text)"
aws dynamodb update-item --table-name "$REQUESTS_TABLE" \
  --key '{"request_id":{"S":"'"$RID"'"}}' \
  --update-expression 'SET outcome = :o' \
  --expression-attribute-values '{":o":{"S":"completed"}}'
aws stepfunctions send-task-success --task-token "$TOKEN" \
  --task-output '{"status":"verified"}'      # identity review
# For case review: --task-output '{"decision":"resolved"}'

# 10. Retrieve the pack in test (production uses the authenticated pack endpoint).
KEY="$(aws dynamodb get-item --table-name "$REQUESTS_TABLE" \
  --key '{"request_id":{"S":"'"$RID"'"}}' --query 'Item.pack_key.S' --output text)"
aws s3 presign "s3://$PACK_BUCKET/$KEY" --expires-in 900

# 11. Authenticated path (test auth flow enabled only in non-production).
aws cognito-idp admin-create-user --user-pool-id "$USER_POOL_ID" \
  --username "$TEST_EMAIL" --message-action SUPPRESS \
  --user-attributes Name=email,Value="$TEST_EMAIL" Name=email_verified,Value=true
TEST_PASSWORD="$(openssl rand -base64 18)Aa1!"   # throwaway, non-production only
aws cognito-idp admin-set-user-password --user-pool-id "$USER_POOL_ID" \
  --username "$TEST_EMAIL" --password "$TEST_PASSWORD" --permanent
ID_TOKEN="$(aws cognito-idp admin-initiate-auth --user-pool-id "$USER_POOL_ID" \
  --client-id "$CLIENT_ID" --auth-flow ADMIN_USER_PASSWORD_AUTH \
  --auth-parameters USERNAME="$TEST_EMAIL",PASSWORD="$TEST_PASSWORD" \
  --query 'AuthenticationResult.IdToken' --output text)"
curl -sS -X POST "$API_ENDPOINT/requests" \
  -H "authorization: Bearer $ID_TOKEN" -H 'content-type: application/json' \
  -d '{"request_type":"correction","proposed_changes":{"delivery_name":"Corrected Name"}}'

# 12. Negative and operational tests.
curl -sS -o /dev/null -w '%{http_code}\n' -X POST "$API_ENDPOINT/public/requests" \
  -H 'content-type: application/json' \
  -d '{"request_type":"bogus","identifier":"'"$TEST_EMAIL"'"}'            # expect 400
curl -sS -o /dev/null -w '%{http_code}\n' "$API_ENDPOINT/requests/$RID"     # expect 401
for i in 1 2 3 4 5 6; do                                                     # expect lockout
  curl -sS -o /dev/null -w '%{http_code} ' -X POST \
    "$API_ENDPOINT/public/requests/$RID/verify" -H 'content-type: application/json' \
    -d '{"code":"000000"}'
done; echo
aws lambda invoke --function-name "$WORKER_FUNCTION" \
  --cli-binary-format raw-in-base64-out --payload '{"action":"sla_sweep"}' /tmp/sla.json \
  && cat /tmp/sla.json
