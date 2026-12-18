# ---------- Session variables (set in your shell or CI secrets, never in code) ----------
export AWS_REGION="${AWS_REGION:-ap-south-1}"        # Mumbai; use ap-south-2 for Hyderabad
export EVIDENCE_BUCKET="<your-evidence-bucket>"       # output of the Terraform module
export EVIDENCE_KMS_KEY_ID="<your-evidence-kms-key>"  # output of the Terraform module
export INQUIRY_ID="INQ-2027-001"
export ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"

# ---------- 1. Verify the vault is actually immutable ----------
aws s3api get-object-lock-configuration --bucket "$EVIDENCE_BUCKET" --region "$AWS_REGION"
aws s3api get-bucket-versioning        --bucket "$EVIDENCE_BUCKET" --region "$AWS_REGION"
aws s3api get-bucket-encryption        --bucket "$EVIDENCE_BUCKET" --region "$AWS_REGION"

# ---------- 2. Apply a legal hold to every object under the matter prefix ----------
aws s3api list-objects-v2 --bucket "$EVIDENCE_BUCKET" \
  --prefix "inquiries/${INQUIRY_ID}/" --query 'Contents[].Key' --output text \
  | tr '\t' '\n' | while read -r KEY; do
      [ -z "$KEY" ] && continue
      aws s3api put-object-legal-hold --bucket "$EVIDENCE_BUCKET" --key "$KEY" \
        --legal-hold Status=ON --region "$AWS_REGION" && echo "HOLD ON: $KEY"
    done

# ---------- 3. Run an evidence query in CloudTrail Lake ----------
# EDS_ID is the event data store ID printed by the Terraform outputs.
QUERY_ID="$(aws cloudtrail start-query --region "$AWS_REGION" \
  --query-statement "SELECT eventTime, eventName, userIdentity.arn, sourceIPAddress \
FROM ${EDS_ID} WHERE eventName IN ('PutObject','DeleteObject','PutObjectLegalHold') \
AND eventTime > '2027-05-01 00:00:00' ORDER BY eventTime" \
  --query QueryId --output text)"
aws cloudtrail describe-query --event-data-store "$EDS_ID" --query-id "$QUERY_ID" --region "$AWS_REGION"
aws cloudtrail get-query-results --event-data-store "$EDS_ID" --query-id "$QUERY_ID" --region "$AWS_REGION" > "query-${QUERY_ID}.json"
sha256sum "query-${QUERY_ID}.json" | tee "query-${QUERY_ID}.json.sha256"

# ---------- 4. Audit Manager: list assessments and evidence folders ----------
aws auditmanager list-assessments --region "$AWS_REGION"
aws auditmanager get-evidence-folders-by-assessment --assessment-id "$ASSESSMENT_ID" \
  --max-results 50 --region "$AWS_REGION"

# ---------- 5. Macie pre-scan of the staging bucket before sealing the pack ----------
aws macie2 create-classification-job --region "$AWS_REGION" \
  --job-type ONE_TIME --name "prescan-${INQUIRY_ID}" \
  --client-token "$(uuidgen)" \
  --s3-job-definition "{\"bucketDefinitions\":[{\"accountId\":\"${ACCOUNT_ID}\",\"buckets\":[\"${STAGING_BUCKET}\"]}]}"

# ---------- 6. Athena: query the pack index (index.jsonl written by the pack script) ----------
aws athena start-query-execution --region "$AWS_REGION" \
  --work-group "$ATHENA_WORKGROUP" \
  --query-execution-context "Database=${ATHENA_DATABASE}" \
  --result-configuration "OutputLocation=s3://${ATHENA_RESULTS_BUCKET}/results/" \
  --query-string "SELECT category, count(*) AS items, sum(size) AS bytes FROM inquiry_index GROUP BY category"

# ---------- 7. Start the evidence workflow (Step Functions) ----------
aws stepfunctions start-execution --region "$AWS_REGION" \
  --state-machine-arn "$EVIDENCE_STATE_MACHINE_ARN" \
  --name "${INQUIRY_ID}-$(date +%s)" \
  --input "{\"inquiry_id\":\"${INQUIRY_ID}\"}"

# ---------- 8. Build and verify the pack ----------
python3 inquiry_pack.py build  --config pack_config.json --dry-run
python3 inquiry_pack.py build  --config pack_config.json
python3 inquiry_pack.py verify --inquiry-id "$INQUIRY_ID"
