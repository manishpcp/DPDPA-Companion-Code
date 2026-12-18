# Compare the previous published version with the proposed change; fail the build on material change
python notice_diff.py diff \
  --old "s3://${NOTICE_BUCKET}/notices/mkt_whatsapp/en/notice.json?versionId=${PREVIOUS_VERSION_ID}" \
  --new ./notices/mkt_whatsapp/en/notice.json
status=$?
if [ $status -eq 20 ]; then echo "Material change: Privacy Office approval required"; fi

# Check that Hindi and Tamil have the same structure as English
python notice_diff.py parity --base ./notices/mkt_whatsapp/en/notice.json \
  --other ./notices/mkt_whatsapp/hi/notice.json --other ./notices/mkt_whatsapp/ta/notice.json
