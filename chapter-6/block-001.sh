# ---------- 0. Environment (never commit real values) ----------
export AWS_REGION="${AWS_REGION:-ap-south-1}"          # Mumbai; ap-south-2 = Hyderabad
export NAME_PREFIX="kiranakart-prod"
export COGNITO_USER_POOL_ID="<set-from-your-environment>"
export COGNITO_APP_CLIENT_ID="<set-from-your-environment>"

# ---------- 1. Read Terraform outputs into shell variables ----------
export TABLE_NAME="$(terraform output -raw table_name)"
export KMS_KEY_ARN="$(terraform output -raw kms_key_arn)"
export API_ENDPOINT="$(terraform output -raw api_endpoint)"
export HMAC_SECRET_ID="$(terraform output -raw hmac_secret_id)"
export QUEUE_URL="$(terraform output -raw withdrawal_queue_url)"
export LAMBDA_NAME="$(terraform output -raw lambda_name)"
export LAMBDA_ROLE_NAME="$(terraform output -raw lambda_role_name)"
export LAMBDA_ROLE_ARN="$(aws iam get-role --role-name "$LAMBDA_ROLE_NAME" --query 'Role.Arn' --output text)"

# ---------- 2. Populate the HMAC pseudonymisation key (once; keep it out of shell history) ----------
umask 077
aws secretsmanager get-random-password --password-length 64 --exclude-punctuation \
  --query RandomPassword --output text --region "$AWS_REGION" > /tmp/hmac.key
aws secretsmanager put-secret-value --secret-id "$HMAC_SECRET_ID" \
  --secret-string file:///tmp/hmac.key --region "$AWS_REGION"
shred -u /tmp/hmac.key

# ---------- 3. Control checks: PITR, encryption, key rotation, deletion protection ----------
aws dynamodb describe-continuous-backups --table-name "$TABLE_NAME" --region "$AWS_REGION" \
  --query 'ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus'
aws dynamodb describe-table --table-name "$TABLE_NAME" --region "$AWS_REGION" \
  --query 'Table.{SSE:SSEDescription.Status,Deletion:DeletionProtectionEnabled}'
aws kms get-key-rotation-status --key-id "$KMS_KEY_ARN" --region "$AWS_REGION"

# ---------- 4. Prove the Lambda role cannot update or delete ledger rows ----------
aws iam simulate-principal-policy \
  --policy-source-arn "$LAMBDA_ROLE_ARN" \
  --action-names dynamodb:UpdateItem dynamodb:DeleteItem dynamodb:PutItem dynamodb:Query \
  --resource-arns "$(aws dynamodb describe-table --table-name "$TABLE_NAME" --region "$AWS_REGION" \
        --query 'Table.TableArn' --output text)" \
  --query 'EvaluationResults[].{Action:EvalActionName,Decision:EvalDecision}' --output table

# ---------- 5. Obtain a test JWT (test user credentials come from the environment) ----------
# Requires the app client to allow USER_PASSWORD_AUTH for this test user only.
export ID_TOKEN="$(aws cognito-idp initiate-auth --auth-flow USER_PASSWORD_AUTH \
  --client-id "$COGNITO_APP_CLIENT_ID" \
  --auth-parameters "USERNAME=${TEST_USERNAME},PASSWORD=${TEST_PASSWORD}" \
  --region "$AWS_REGION" --query 'AuthenticationResult.IdToken' --output text)"

# ---------- 6. Smoke test: grant, withdraw, read back ----------
curl -sS -X POST "${API_ENDPOINT}/consents" \
  -H "Authorization: Bearer ${ID_TOKEN}" -H "Content-Type: application/json" \
  -d '{"purpose_id":"mkt_whatsapp","purpose_version":"1","event_type":"GRANTED",
       "notice_version":"2026-12-01.en.v3","notice_language":"en",
       "channel":"mobile_app","ui_surface":"onboarding_sheet"}'

curl -sS -X POST "${API_ENDPOINT}/consents" \
  -H "Authorization: Bearer ${ID_TOKEN}" -H "Content-Type: application/json" \
  -d '{"purpose_id":"mkt_whatsapp","purpose_version":"1","event_type":"WITHDRAWN",
       "notice_version":"2026-12-01.en.v3","notice_language":"en",
       "channel":"mobile_app","ui_surface":"settings_privacy"}'

SUB="$(python3 - <<'PY'
import base64, json, os
p = os.environ["ID_TOKEN"].split(".")[1]
p += "=" * (-len(p) % 4)
print(json.loads(base64.urlsafe_b64decode(p))["sub"])
PY
)"
curl -sS "${API_ENDPOINT}/consents/${SUB}" -H "Authorization: Bearer ${ID_TOKEN}"

# ---------- 7. Confirm the withdrawal reached the fan-out queue ----------
aws sqs receive-message --queue-url "$QUEUE_URL" --max-number-of-messages 1 \
  --wait-time-seconds 10 --region "$AWS_REGION"

# ---------- 8. Negative test: a request without a token must be rejected (expect 401) ----------
curl -s -o /dev/null -w "%{http_code}\n" "${API_ENDPOINT}/consents/${SUB}"

# ---------- 9. Export a ledger snapshot for audit evidence (needs PITR enabled) ----------
aws dynamodb export-table-to-point-in-time \
  --table-arn "$(aws dynamodb describe-table --table-name "$TABLE_NAME" --region "$AWS_REGION" --query 'Table.TableArn' --output text)" \
  --s3-bucket "$EVIDENCE_BUCKET" --s3-prefix "consent-ledger-exports/" \
  --export-format DYNAMODB_JSON --region "$AWS_REGION"
