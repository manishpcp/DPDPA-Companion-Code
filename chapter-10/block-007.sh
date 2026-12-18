#!/usr/bin/env bash
# evidence_runbook.sh - preserve evidence for a suspected exposed-bucket incident.
# Run from an incident-response role. Preserve first, contain second.
set -euo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
: "${INCIDENT_ID:?set INCIDENT_ID (for example PDB-20261205-AB12CD)}"
: "${TARGET_BUCKET:?bucket under investigation}"
: "${EVIDENCE_BUCKET:?object-locked evidence bucket from the Terraform module}"
: "${EVIDENCE_KMS_KEY_ARN:?KMS key ARN used for the evidence bucket}"
: "${CLOUDTRAIL_EDS_ID:?CloudTrail Lake event data store ID}"
: "${WINDOW_START:?ISO timestamp for the start of the exposure window, e.g. 2026-12-04 15:00:00}"

ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
WORKDIR="$(mktemp -d)/${INCIDENT_ID}"
mkdir -p "${WORKDIR}"
EVIDENCE_PREFIX="s3://${EVIDENCE_BUCKET}/incidents/${INCIDENT_ID}"

date -u +"%Y-%m-%dT%H:%M:%SZ" > "${WORKDIR}/00-evidence-start-utc.txt"
aws sts get-caller-identity > "${WORKDIR}/01-responder-identity.json"

echo "== 1. Snapshot bucket configuration BEFORE containment"
aws s3api get-bucket-policy-status   --bucket "${TARGET_BUCKET}" > "${WORKDIR}/10-policy-status.json"  || true
aws s3api get-bucket-policy          --bucket "${TARGET_BUCKET}" > "${WORKDIR}/11-bucket-policy.json"  || true
aws s3api get-bucket-acl             --bucket "${TARGET_BUCKET}" > "${WORKDIR}/12-bucket-acl.json"     || true
aws s3api get-public-access-block    --bucket "${TARGET_BUCKET}" > "${WORKDIR}/13-public-access-block.json" || true
aws s3api get-bucket-logging         --bucket "${TARGET_BUCKET}" > "${WORKDIR}/14-bucket-logging.json" || true
aws s3api get-bucket-versioning      --bucket "${TARGET_BUCKET}" > "${WORKDIR}/15-bucket-versioning.json" || true
aws configservice get-resource-config-history \
  --resource-type AWS::S3::Bucket --resource-id "${TARGET_BUCKET}" --limit 10 \
  > "${WORKDIR}/16-config-history.json" || true

echo "== 2. Contain: enable Block Public Access on the bucket"
aws s3api put-public-access-block --bucket "${TARGET_BUCKET}" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
date -u +"%Y-%m-%dT%H:%M:%SZ" > "${WORKDIR}/20-containment-utc.txt"

echo "== 3. CloudTrail Lake: who accessed the bucket during the window"
QUERY_ID="$(aws cloudtrail start-query --query-statement "
  SELECT eventTime, userIdentity.type AS identityType, sourceIPAddress, userAgent, eventName,
         element_at(requestParameters, 'key') AS objectKey
  FROM ${CLOUDTRAIL_EDS_ID}
  WHERE eventName IN ('GetObject','ListObjects','ListObjectsV2')
    AND element_at(requestParameters, 'bucketName') = '${TARGET_BUCKET}'
    AND eventTime > '${WINDOW_START}'
  ORDER BY eventTime" --query QueryId --output text)"

for _ in $(seq 1 60); do
  STATUS="$(aws cloudtrail describe-query --query-id "${QUERY_ID}" --query QueryStatus --output text)"
  [[ "${STATUS}" == "FINISHED" ]] && break
  [[ "${STATUS}" == "FAILED" || "${STATUS}" == "CANCELLED" || "${STATUS}" == "TIMED_OUT" ]] && {
    echo "CloudTrail Lake query ended with ${STATUS}" >&2; break; }
  sleep 5
done
aws cloudtrail get-query-results --query-id "${QUERY_ID}" > "${WORKDIR}/30-cloudtrail-access.json" || true

echo "== 4. GuardDuty findings for the bucket (including archived ones)"
DETECTOR_ID="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
aws guardduty list-findings --detector-id "${DETECTOR_ID}" \
  --finding-criteria "{\"Criterion\":{\"resource.s3BucketDetails.name\":{\"Eq\":[\"${TARGET_BUCKET}\"]},\"service.archived\":{\"Eq\":[\"true\",\"false\"]}}}" \
  --query FindingIds --output json > "${WORKDIR}/40-guardduty-finding-ids.json"
if [[ "$(jq 'length' "${WORKDIR}/40-guardduty-finding-ids.json")" -gt 0 ]]; then
  aws guardduty get-findings --detector-id "${DETECTOR_ID}" \
    --finding-ids "file://${WORKDIR}/40-guardduty-finding-ids.json" > "${WORKDIR}/41-guardduty-findings.json"
fi

echo "== 5. Macie: scope the personal data inside the bucket"
JOB_ID="$(aws macie2 create-classification-job --job-type ONE_TIME --name "${INCIDENT_ID}-scope" \
  --s3-job-definition "{\"bucketDefinitions\":[{\"accountId\":\"${ACCOUNT_ID}\",\"buckets\":[\"${TARGET_BUCKET}\"]}]}" \
  --query jobId --output text)"
echo "${JOB_ID}" > "${WORKDIR}/50-macie-job-id.txt"
# Later, once the job completes:
# aws macie2 list-findings --finding-criteria "{\"criterion\":{\"classificationDetails.jobId\":{\"eq\":[\"${JOB_ID}\"]}}}"

echo "== 6. Hash and upload evidence to the object-locked bucket"
( cd "${WORKDIR}" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
aws s3 cp "${WORKDIR}" "${EVIDENCE_PREFIX}/" --recursive --sse aws:kms --sse-kms-key-id "${EVIDENCE_KMS_KEY_ARN}"

echo "== 7. Timeline entry in Incident Manager (optional)"
if [[ -n "${INCIDENT_RECORD_ARN:-}" ]]; then
  aws ssm-incidents create-timeline-event --incident-record-arn "${INCIDENT_RECORD_ARN}" \
    --event-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --event-type "Custom Event" \
    --event-data '"Evidence bundle hashed and uploaded to the evidence bucket"'
fi
echo "Done. Evidence at ${EVIDENCE_PREFIX}/"
