#!/usr/bin/env bash
# child_audience_check.sh - verify minors are excluded from ad-audience exports.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
: "${ATHENA_WORKGROUP:?Athena workgroup (with an enforced result location, or set ATHENA_OUTPUT_S3)}"
: "${ATHENA_DATABASE:?Glue database containing the tables}"
: "${AUDIENCE_TABLE:?table of the exported ad audience (column user_id)}"
: "${PROFILE_TABLE:?profile table (columns user_id, age_band)}"
: "${RECORDS_TABLE:?consent records DynamoDB table name}"
: "${APPCONFIG_APP:?AppConfig application ID}"
: "${APPCONFIG_ENV:?AppConfig environment ID}"
: "${APPCONFIG_PROFILE:?AppConfig configuration profile ID}"

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
FAIL=0

echo "== 1. Audience export contains no UNDER_18 and no unclassified users"
SQL="SELECT COALESCE(SUM(CASE WHEN p.age_band = 'UNDER_18' THEN 1 ELSE 0 END), 0) AS child_rows,
            COALESCE(SUM(CASE WHEN p.age_band IS NULL OR p.age_band = 'UNKNOWN' THEN 1 ELSE 0 END), 0) AS unclassified_rows
     FROM ${AUDIENCE_TABLE} a LEFT JOIN ${PROFILE_TABLE} p ON a.user_id = p.user_id"

OUT_ARGS=()
if [[ -n "${ATHENA_OUTPUT_S3:-}" ]]; then
  OUT_ARGS=(--result-configuration "OutputLocation=${ATHENA_OUTPUT_S3}")
fi

QID="$(aws athena start-query-execution --work-group "${ATHENA_WORKGROUP}" \
  --query-execution-context "Database=${ATHENA_DATABASE}" \
  --query-string "${SQL}" "${OUT_ARGS[@]}" --query QueryExecutionId --output text)"

for _ in $(seq 1 60); do
  STATE="$(aws athena get-query-execution --query-execution-id "${QID}" \
    --query QueryExecution.Status.State --output text)"
  case "${STATE}" in
    SUCCEEDED) break ;;
    FAILED|CANCELLED) echo "Athena query ${STATE}" >&2; exit 2 ;;
  esac
  sleep 3
done

read -r CHILD UNCLASSIFIED < <(aws athena get-query-results --query-execution-id "${QID}" \
  --query 'ResultSet.Rows[1].Data[*].VarCharValue' --output text)
echo "child_rows=${CHILD} unclassified_rows=${UNCLASSIFIED}"
[[ "${CHILD}" == "0" ]] || { echo "FAIL: minors present in ad audience" >&2; FAIL=1; }
[[ "${UNCLASSIFIED}" == "0" ]] || { echo "FAIL: unclassified users present in ad audience" >&2; FAIL=1; }

echo "== 2. No consent still ACTIVE after its expiry (sweeper drift)"
STALE="$(aws dynamodb query --table-name "${RECORDS_TABLE}" --index-name status-expiry-index \
  --key-condition-expression "#s = :a AND expires_at_epoch <= :now" \
  --expression-attribute-names '{"#s":"status"}' \
  --expression-attribute-values "{\":a\":{\"S\":\"ACTIVE\"},\":now\":{\"N\":\"$(date +%s)\"}}" \
  --select COUNT --query Count --output text)"
echo "stale_active_consents=${STALE}"
[[ "${STALE}" == "0" ]] || { echo "FAIL: expired consents still ACTIVE" >&2; FAIL=1; }

echo "== 3. Kill-switch flags for minors are OFF in AppConfig"
TOKEN="$(aws appconfigdata start-configuration-session \
  --application-identifier "${APPCONFIG_APP}" --environment-identifier "${APPCONFIG_ENV}" \
  --configuration-profile-identifier "${APPCONFIG_PROFILE}" \
  --query InitialConfigurationToken --output text)"
aws appconfigdata get-latest-configuration --configuration-token "${TOKEN}" "${TMP}/flags.json" > /dev/null
if jq -e '.ads_to_minors.enabled == false and .behavioural_tracking_minors.enabled == false and .personalised_recs_minors.enabled == false' \
     "${TMP}/flags.json" > /dev/null; then
  echo "minor kill-switch flags are off"
else
  echo "FAIL: a minor kill-switch flag is not off" >&2; FAIL=1
fi

exit "${FAIL}"
