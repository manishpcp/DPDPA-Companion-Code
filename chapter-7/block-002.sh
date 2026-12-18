#!/usr/bin/env bash
# Snapshot all current notices for audit evidence.
# Env: NOTICE_BUCKET, EVIDENCE_BUCKET, AWS_REGION
set -euo pipefail
: "${NOTICE_BUCKET:?Set NOTICE_BUCKET}" "${EVIDENCE_BUCKET:?Set EVIDENCE_BUCKET}" "${AWS_REGION:?Set AWS_REGION}"
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/files"
MANIFEST="$WORK/manifest.json"
echo '[]' > "$MANIFEST"

aws s3api list-object-versions --bucket "$NOTICE_BUCKET" --prefix notices/ --region "$AWS_REGION" \
  --query 'Versions[?IsLatest==`true`].[Key,VersionId,LastModified]' --output text |
while IFS=$'\t' read -r key vid modified; do
  case "$key" in */notice.json) ;; *) continue ;; esac
  dest="$WORK/files/$key"
  mkdir -p "$(dirname "$dest")"
  aws s3api get-object --bucket "$NOTICE_BUCKET" --key "$key" --version-id "$vid" \
    --region "$AWS_REGION" "$dest" > /dev/null
  sum="$(sha256sum "$dest" | cut -d' ' -f1)"
  jq --arg k "$key" --arg v "$vid" --arg m "$modified" --arg s "$sum" \
    '. + [{key:$k, version_id:$v, last_modified:$m, sha256:$s}]' "$MANIFEST" > "$MANIFEST.tmp"
  mv "$MANIFEST.tmp" "$MANIFEST"
done

COUNT="$(jq 'length' "$MANIFEST")"
[ "$COUNT" -gt 0 ] || { echo "No notices found under notices/" >&2; exit 1; }

tar -czf "$WORK/notices-$STAMP.tgz" -C "$WORK/files" .
aws s3 cp "$WORK/notices-$STAMP.tgz" "s3://${EVIDENCE_BUCKET}/notice-snapshots/${STAMP}/notices.tgz" --region "$AWS_REGION"
aws s3 cp "$MANIFEST" "s3://${EVIDENCE_BUCKET}/notice-snapshots/${STAMP}/manifest.json" --region "$AWS_REGION"
echo "Snapshot ${STAMP}: ${COUNT} notices archived."
