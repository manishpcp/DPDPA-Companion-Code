#!/usr/bin/env bash
# cm_webhook_harness.sh â€” sandbox test harness for the consent webhook.
# Usage: source your env, then ./cm_webhook_harness.sh
set -euo pipefail

: "${AWS_REGION:=ap-south-1}"; export AWS_REGION AWS_DEFAULT_REGION="${AWS_REGION}"
: "${WEBHOOK_URL:?terraform output webhook_url}"
: "${CM_KEYS_SECRET_ID:?terraform output cm_keys_secret_id (SANDBOX ONLY: this script overwrites it)}"
: "${QUEUE_URL:?terraform output queue_url}"
: "${DLQ_URL:?terraform output dlq_url}"
: "${STATE_TABLE:?terraform output state_table}"
: "${DATA_FIDUCIARY_ID:?the identifier the receiver expects in artefact.data_fiduciary_id}"

WORK="$(mktemp -d)"; trap 'rm -rf "${WORK}"' EXIT
PASS=0; FAIL=0

# ---- test key pair, published to the sandbox secret ----
openssl ecparam -name prime256v1 -genkey -noout -out "${WORK}/key.pem"
openssl ec -in "${WORK}/key.pem" -pubout -out "${WORK}/pub.pem" 2>/dev/null
KID="sandbox-$(date +%s)"
jq -n --arg kid "${KID}" --rawfile pem "${WORK}/pub.pem" '{keys: {($kid): $pem}}' > "${WORK}/keys.json"
aws secretsmanager put-secret-value --secret-id "${CM_KEYS_SECRET_ID}" \
  --secret-string "file://${WORK}/keys.json" >/dev/null
echo "Published sandbox key ${KID}"

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

make_event() {  # type, event_id, artefact_id, version -> file path
  local out="${WORK}/evt-$2.json"
  jq -n --arg t "$1" --arg e "$2" --arg a "$3" --argjson v "$4" \
        --arg df "${DATA_FIDUCIARY_ID}" --arg ts "$(now)" '
    {schema_version:"0.1-illustrative", event_id:$e, event_type:$t, occurred_at:$ts,
     consent_manager:{id:"sandbox-cm", registration_ref:"SANDBOX"},
     artefact:{artefact_id:$a, version:$v, data_principal_ref:"dp_tok_test_001",
       data_fiduciary_id:$df,
       purposes:[{purpose_code:"PERSONALISED_OFFERS", description:"Offers based on past orders", data_categories:["order_history"]}],
       notice:{notice_id:"n-1", notice_version:"2026-12-01", notice_hash:"0000000000000000000000000000000000000000000000000000000000000000"},
       validity:{from:$ts, to:"2027-12-05T00:00:00Z"}, language:"en"}}
    + (if $t=="CONSENT_WITHDRAWN" then {withdrawal:{effective_at:$ts, reason_code:"USER_REQUEST"}} else {} end)' > "${out}"
  echo "${out}"
}

post() {  # sign_file, body_file, timestamp, kid -> prints HTTP status
  local sign_file="$1" body_file="$2" ts="$3" kid="$4" sig
  { printf '%s.' "${ts}"; cat "${sign_file}"; } > "${WORK}/msg.bin"
  sig="$(openssl dgst -sha256 -sign "${WORK}/key.pem" "${WORK}/msg.bin" | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  curl -sS -o "${WORK}/resp.json" -w '%{http_code}' -X POST "${WEBHOOK_URL}" \
    -H 'Content-Type: application/json' \
    -H "X-Key-Id: ${kid}" -H "X-Timestamp: ${ts}" -H "X-Signature: ${sig}" \
    --data-binary "@${body_file}"
}

expect() {  # label, expected, actual
  if [[ "$2" == "$3" ]]; then echo "PASS  $1 ($3)"; PASS=$((PASS+1)); else echo "FAIL  $1 (expected $2, got $3)"; FAIL=$((FAIL+1)); fi
}

ART="$(uuidgen | tr 'A-Z' 'a-z')"; E1="$(uuidgen | tr 'A-Z' 'a-z')"; E2="$(uuidgen | tr 'A-Z' 'a-z')"; E3="$(uuidgen | tr 'A-Z' 'a-z')"
TS="$(date +%s)"

GRANT="$(make_event CONSENT_GRANTED "${E1}" "${ART}" 1)"
expect "valid grant"                 202 "$(post "${GRANT}" "${GRANT}" "${TS}" "${KID}")"
expect "duplicate delivery (same event)" 202 "$(post "${GRANT}" "${GRANT}" "${TS}" "${KID}")"

OTHER="$(make_event CONSENT_GRANTED "${E3}" "${ART}" 1)"
expect "tampered body"               401 "$(post "${GRANT}" "${OTHER}" "${TS}" "${KID}")"
expect "stale timestamp"             401 "$(post "${GRANT}" "${GRANT}" "$((TS-3600))" "${KID}")"
expect "unknown key id"              401 "$(post "${GRANT}" "${GRANT}" "${TS}" "no-such-kid")"

echo '{"schema_version":"0.1-illustrative"}' > "${WORK}/bad.json"
expect "signed but malformed"        400 "$(post "${WORK}/bad.json" "${WORK}/bad.json" "${TS}" "${KID}")"

WD="$(make_event CONSENT_WITHDRAWN "${E2}" "${ART}" 2)"
expect "withdrawal v2"               202 "$(post "${WD}" "${WD}" "${TS}" "${KID}")"

# Out-of-order: an older grant arrives after the withdrawal. API accepts; the worker must ignore it.
LATE="$(make_event CONSENT_GRANTED "${E3}" "${ART}" 1)"
expect "late stale grant accepted at edge" 202 "$(post "${LATE}" "${LATE}" "${TS}" "${KID}")"

echo "Waiting for the worker..."; sleep 15

STATUS="$(aws dynamodb get-item --table-name "${STATE_TABLE}" \
  --key "{\"artefact_id\":{\"S\":\"${ART}\"}}" --query 'Item.status.S' --output text 2>/dev/null || echo MISSING)"
expect "state is WITHDRAWN after out-of-order grant" WITHDRAWN "${STATUS}"

DLQ_DEPTH="$(aws sqs get-queue-attributes --queue-url "${DLQ_URL}" \
  --attribute-names ApproximateNumberOfMessages --query 'Attributes.ApproximateNumberOfMessages' --output text)"
expect "DLQ is empty" 0 "${DLQ_DEPTH}"

echo "PASS=${PASS} FAIL=${FAIL}"
aws sqs get-queue-attributes --queue-url "${QUEUE_URL}" \
  --attribute-names ApproximateNumberOfMessages ApproximateNumberOfMessagesNotVisible --output table
[[ "${FAIL}" -eq 0 ]]
