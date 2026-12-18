#!/usr/bin/env bash
# Exports the data that feeds the penalty exposure model and dashboards.
# Requires: AWS CLI v2, jq. GNU date (on macOS use gdate or set START/END yourself).
set -euo pipefail

: "${AWS_REGION:?Set AWS_REGION, for example ap-south-1 or ap-south-2}"
: "${REPORT_BUCKET:?Set REPORT_BUCKET to the reporting bucket created by Terraform}"
: "${CUR_DATABASE:?Set CUR_DATABASE to the Glue database created for the CUR Athena artifacts}"
: "${CUR_TABLE:?Set CUR_TABLE to the CUR table name}"
ATHENA_WORKGROUP="${ATHENA_WORKGROUP:-kiranakart-dpdpa-risk}"
NAME_PREFIX="${NAME_PREFIX:-kiranakart-dpdpa-risk}"
RESULTS_PREFIX="${RESULTS_PREFIX:-exposure-results}"
QUICKSIGHT_REGION="${QUICKSIGHT_REGION:-$AWS_REGION}"
START="${START:-$(date -u -d '-90 days' +%Y-%m-01)}"
END="${END:-$(date -u +%Y-%m-%d)}"
OUT_DIR="${OUT_DIR:-out}"
mkdir -p "$OUT_DIR"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"

echo "== 1. Activate the cost allocation tag (Cost Explorer API is served from us-east-1)"
# The tag key must already appear on at least one billed resource before it can be activated.
aws ce update-cost-allocation-tags-status --region us-east-1 \
  --cost-allocation-tags-status TagKey=dpdpa:obligation,Status=Active || \
  echo "Tag not yet visible in billing data; tag resources first and retry."

echo "== 2. Tag compliance tooling with the obligation it serves (set DPDPA_SEC_ARNS first)"
if [[ -n "${DPDPA_SEC_ARNS:-}" ]]; then
  # shellcheck disable=SC2086
  aws resourcegroupstaggingapi tag-resources --region "$AWS_REGION" \
    --resource-arn-list $DPDPA_SEC_ARNS --tags dpdpa:obligation=OBL-SEC
fi

echo "== 3. Cost Explorer: spend by obligation tag ($START to $END)"
aws ce get-cost-and-usage --region us-east-1 \
  --time-period Start="$START",End="$END" --granularity MONTHLY \
  --metrics UnblendedCost --group-by Type=TAG,Key=dpdpa:obligation \
  --output json > "$OUT_DIR/cost_by_obligation.json"
jq -r '["month","tag","unblended_cost_usd"],
       (.ResultsByTime[] | .TimePeriod.Start as $m | .Groups[]
        | [$m, .Keys[0], .Metrics.UnblendedCost.Amount]) | @csv' \
  "$OUT_DIR/cost_by_obligation.json" > "$OUT_DIR/cost_by_obligation.csv"

echo "== 4. Confirm the CUR definition exists"
aws cur describe-report-definitions --region us-east-1 \
  --query 'ReportDefinitions[].{Name:ReportName,Bucket:S3Bucket,Format:Format,Artifacts:AdditionalArtifacts}' \
  --output table

echo "== 5. Security Hub posture inputs for the model"
aws securityhub get-enabled-standards --region "$AWS_REGION" \
  --query 'StandardsSubscriptions[].{Standard:StandardsArn,Status:StandardsStatus}' --output table
FAILED="$(aws securityhub get-findings --region "$AWS_REGION" \
  --filters '{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}],"ComplianceStatus":[{"Value":"FAILED","Comparison":"EQUALS"}],"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"},{"Value":"HIGH","Comparison":"EQUALS"}]}' \
  --max-items 5000 --query 'Findings[].Id' --output text | tr '\t' '\n' | sed '/^$/d' | wc -l)"
echo "Failed HIGH/CRITICAL findings (capped at 5000): $FAILED"
echo "{\"failed_high_critical_findings\": $FAILED, \"captured_at\": \"$(date -u +%FT%TZ)\"}" \
  > "$OUT_DIR/security_hub_posture.json"

echo "== 6. Athena: CUR spend by obligation tag for the previous full month"
LAST_MONTH="$(date -u -d "$(date -u +%Y-%m-01) -1 day" +%Y:%-m)"
YEAR="${LAST_MONTH%:*}"
MONTH="${LAST_MONTH#*:}"
QUERY="SELECT resource_tags_user_dpdpa_obligation AS obligation,
              round(sum(line_item_unblended_cost), 2) AS cost_usd
       FROM \"${CUR_DATABASE}\".\"${CUR_TABLE}\"
       WHERE year = '${YEAR}' AND month = '${MONTH}'
       GROUP BY 1 ORDER BY 2 DESC"
QID="$(aws athena start-query-execution --region "$AWS_REGION" \
  --work-group "$ATHENA_WORKGROUP" --query-string "$QUERY" \
  --query QueryExecutionId --output text)"
for _ in $(seq 1 60); do
  STATE="$(aws athena get-query-execution --region "$AWS_REGION" --query-execution-id "$QID" \
    --query 'QueryExecution.Status.State' --output text)"
  [[ "$STATE" == "SUCCEEDED" ]] && break
  [[ "$STATE" == "FAILED" || "$STATE" == "CANCELLED" ]] && { echo "Athena query $STATE"; exit 1; }
  sleep 5
done
if [[ "$STATE" != "SUCCEEDED" ]]; then
  aws athena stop-query-execution --region "$AWS_REGION" --query-execution-id "$QID"
  printf 'Athena query %s timed out\n' "$QID" >&2
  exit 1
fi
aws athena get-query-results --region "$AWS_REGION" --query-execution-id "$QID" \
  --query 'ResultSet.Rows[*].Data[*].VarCharValue' --output json \
  | jq -r '.[] | @csv' > "$OUT_DIR/cur_cost_by_obligation.csv"

echo "== 7. Upload model outputs (produced by penalty_exposure_model.py) and refresh QuickSight"
if [[ -f "$OUT_DIR/heatmap.csv" && -f "$OUT_DIR/summary.json" ]]; then
  RUN_ID="$(jq -r '.run_id' "$OUT_DIR/summary.json")"
  aws s3 cp "$OUT_DIR/heatmap.csv" "s3://${REPORT_BUCKET}/${RESULTS_PREFIX}/heatmap/${RUN_ID}.csv" --sse AES256
  aws s3 cp "$OUT_DIR/summary.json" "s3://${REPORT_BUCKET}/${RESULTS_PREFIX}/summary/${RUN_ID}.json" --sse AES256
  aws quicksight create-ingestion --region "$QUICKSIGHT_REGION" --aws-account-id "$ACCOUNT_ID" \
    --data-set-id "${NAME_PREFIX}-heatmap" --ingestion-id "refresh-$(date -u +%Y%m%d%H%M%S)" \
    || echo "QuickSight refresh skipped (dataset not created or insufficient permission)."
fi

echo "== 8. Evidence: reporting bucket controls"
aws s3api get-public-access-block --bucket "$REPORT_BUCKET" > "$OUT_DIR/evidence_public_access_block.json"
aws s3api get-bucket-encryption --bucket "$REPORT_BUCKET" > "$OUT_DIR/evidence_bucket_encryption.json"
echo "Done. Files written to $OUT_DIR/"
