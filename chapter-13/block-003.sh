cat > flags.json <<'JSON'
{
  "version": "1",
  "flags": {
    "ads_to_minors":            { "name": "ads_to_minors" },
    "behavioural_tracking_minors": { "name": "behavioural_tracking_minors" },
    "personalised_recs_minors": { "name": "personalised_recs_minors" }
  },
  "values": {
    "ads_to_minors":            { "enabled": false },
    "behavioural_tracking_minors": { "enabled": false },
    "personalised_recs_minors": { "enabled": false }
  }
}
JSON
aws appconfig create-hosted-configuration-version \
  --application-id "${APPCONFIG_APP}" --configuration-profile-id "${APPCONFIG_PROFILE}" \
  --content-type "application/json" --content fileb://flags.json flags-out.json
