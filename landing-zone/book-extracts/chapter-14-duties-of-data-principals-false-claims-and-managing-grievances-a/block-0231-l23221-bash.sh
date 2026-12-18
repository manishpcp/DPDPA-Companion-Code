#!/usr/bin/env bash
# Chapter 14 - export grievance KPIs. Read-only credentials are sufficient.
# Requires: AWS CLI v2, jq. Uses Athena over the grievance table and CloudWatch custom metrics.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
: "${GRIEVANCE_DB:?Set GRIEVANCE_DB (Athena/Glue database)}"
: "${GRIEVANCE_TABLE:?Set GRIEVANCE_TABLE}"
: "${ATHENA_WORKGROUP:?Set ATHENA_WORKGROUP (workgroup with an encrypted results location)}"
: "${KPI_EXPORT_BUCKET:?Set KPI_EXPORT_BUCKET}"
: "${KPI_EXPORT_KMS_KEY_ID:?Set KPI_EXPORT_KMS_KEY_ID}"
START_DATE="${START_DATE:-$(date -u -d '30 days ago' +%Y-%m-%d)}"   # GNU date; use gdate on macOS
END_DATE="${END_DATE:-$(date -u +%Y-%m-%d)}"
OUT_DIR="${OUT_DIR:-./kpi_$(date -u +%Y%m%d)}"
mkdir -p "$OUT_DIR"

run_athena() {  # $1 = output file name, $2 = SQL
  local qid state
  qid=$(aws athena start-query-execution --work-group "$ATHENA_WORKGROUP" \
        --query-execution-context "Database=${GRIEVANCE_DB}" \
        --query-string "$2" --query 'QueryExecutionId' --output text)
  while :; do
    state=$(aws athena get-query-execution --query-execution-id "$qid" \
            --query 'QueryExecution.Status.State' --output text)
    case "$state" in
      SUCCEEDED) break ;;
      FAILED|CANCELLED) echo "Athena query $1 ended in $state" >&2; return 1 ;;
      *) sleep 3 ;;
    esac
  done
  aws athena get-query-results --query-execution-id "$qid" \
    --query 'ResultSet.Rows[*].Data[*].VarCharValue' --output json | jq -r '.[] | @csv' > "$OUT_DIR/$1"
  echo "wrote $OUT_DIR/$1"
}

# 1. Volume by month, channel and category
run_athena volumes.csv "
SELECT date_format(created_at, '%Y-%m') AS month, channel, category, count(*) AS grievances
FROM ${GRIEVANCE_TABLE}
WHERE date(created_at) BETWEEN date '${START_DATE}' AND date '${END_DATE}'
GROUP BY 1,2,3 ORDER BY 1,4 DESC"

# 2. Closure time (hours) by tier, plus SLA adherence
run_athena closure_by_tier.csv "
SELECT tier,
       count(*) AS closed,
       approx_percentile(date_diff('hour', created_at, closed_at), 0.5) AS p50_hours,
       approx_percentile(date_diff('hour', created_at, closed_at), 0.9) AS p90_hours,
       round(100.0 * sum(CASE WHEN sla_breached THEN 0 ELSE 1 END) / count(*), 1) AS sla_met_pct
FROM ${GRIEVANCE_TABLE}
WHERE closed_at IS NOT NULL AND date(created_at) BETWEEN date '${START_DATE}' AND date '${END_DATE}'
GROUP BY 1 ORDER BY 1"

# 3. Repeat complaints and Board escalations by root cause
run_athena repeat_and_escalation.csv "
SELECT root_cause,
       count(*) AS grievances,
       round(100.0 * sum(CASE WHEN repeat_flag THEN 1 ELSE 0 END) / count(*), 1) AS repeat_pct,
       sum(CASE WHEN board_escalated THEN 1 ELSE 0 END) AS board_escalations
FROM ${GRIEVANCE_TABLE}
WHERE date(created_at) BETWEEN date '${START_DATE}' AND date '${END_DATE}'
GROUP BY 1 ORDER BY 2 DESC"

# 4. Abuse-review quality: how many held requests were later verified as genuine
run_athena abuse_review_quality.csv "
SELECT date_format(created_at, '%Y-%m') AS month,
       count(*) AS held,
       sum(CASE WHEN review_outcome = 'verified_genuine' THEN 1 ELSE 0 END) AS later_verified_genuine,
       round(100.0 * sum(CASE WHEN review_outcome = 'verified_genuine' THEN 1 ELSE 0 END) / count(*), 1) AS false_hold_pct
FROM ${GRIEVANCE_TABLE}
WHERE abuse_review = true AND date(created_at) BETWEEN date '${START_DATE}' AND date '${END_DATE}'
GROUP BY 1 ORDER BY 1"

# 5. Custom CloudWatch metrics (open backlog age, opened vs closed) for the same window
cat > "$OUT_DIR/metric_queries.json" <<JSON
[
  {"Id":"opened","MetricStat":{"Metric":{"Namespace":"${KPI_NAMESPACE:-KiranaKart/Grievances}","MetricName":"GrievanceOpened"},"Period":86400,"Stat":"Sum"}},
  {"Id":"closed","MetricStat":{"Metric":{"Namespace":"${KPI_NAMESPACE:-KiranaKart/Grievances}","MetricName":"GrievanceClosed"},"Period":86400,"Stat":"Sum"}},
  {"Id":"oldest","MetricStat":{"Metric":{"Namespace":"${KPI_NAMESPACE:-KiranaKart/Grievances}","MetricName":"OldestOpenAgeHours"},"Period":86400,"Stat":"Maximum"}}
]
JSON
aws cloudwatch get-metric-data \
  --metric-data-queries "file://$OUT_DIR/metric_queries.json" \
  --start-time "${START_DATE}T00:00:00Z" --end-time "${END_DATE}T00:00:00Z" --output json \
  | jq -r '["metric","timestamp","value"], (.MetricDataResults[] | .Id as $id | [.Timestamps, .Values] | transpose[] | [$id, .[0], .[1]]) | @csv' \
  > "$OUT_DIR/daily_metrics.csv"
echo "wrote $OUT_DIR/daily_metrics.csv"

# 6. Ship the export to an encrypted bucket (no personal data is in these aggregates)
for f in "$OUT_DIR"/*.csv; do
  aws s3 cp "$f" "s3://${KPI_EXPORT_BUCKET}/grievance-kpis/$(basename "$OUT_DIR")/$(basename "$f")" \
    --sse aws:kms --sse-kms-key-id "$KPI_EXPORT_KMS_KEY_ID"
done

# 7. Optional: list QuickSight dashboards for the governance pack
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
aws quicksight list-dashboards --aws-account-id "$ACCOUNT_ID" \
  --query 'DashboardSummaryList[].[Name,DashboardId,LastUpdatedTime]' --output table || true
