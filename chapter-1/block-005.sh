terraform init \
  -backend-config="bucket=${TF_STATE_BUCKET}" \
  -backend-config="key=${TF_STATE_KEY}" \
  -backend-config="region=${TF_STATE_REGION}" \
  -backend-config="kms_key_id=${TF_STATE_KMS_KEY_ID}" \
  -backend-config="encrypt=true" \
  -backend-config="use_lockfile=true"
