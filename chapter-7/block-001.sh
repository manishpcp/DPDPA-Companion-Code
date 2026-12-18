# ---------- 0. Environment (never commit real values) ----------
export AWS_REGION="${AWS_REGION:-ap-south-1}"      # Mumbai; ap-south-2 = Hyderabad
export NOTICE_BUCKET="$(terraform output -raw notice_bucket)"
export EVIDENCE_BUCKET="$(terraform output -raw evidence_bucket)"
export CF_DOMAIN="$(terraform output -raw cloudfront_domain)"
export CF_DISTRIBUTION_ID="$(terraform output -raw cloudfront_distribution_id)"
export TRAIL_NAME="$(terraform output -raw trail_name)"
export APPCONFIG_APP_ID="$(terraform output -raw appconfig_application_id)"
export APPCONFIG_ENV_ID="$(terraform output -raw appconfig_environment_id)"
export APPCONFIG_PROFILE_ID="$(terraform output -raw appconfig_profile_id)"

# ---------- 1. Control checks ----------
aws s3api get-bucket-versioning --bucket "$NOTICE_BUCKET" --region "$AWS_REGION"
aws s3api get-object-lock-configuration --bucket "$NOTICE_BUCKET" --region "$AWS_REGION"
aws s3api get-public-access-block --bucket "$NOTICE_BUCKET" --region "$AWS_REGION"
aws cloudtrail get-event-selectors --trail-name "$TRAIL_NAME" --region "$AWS_REGION"
aws cloudtrail get-trail-status --name "$TRAIL_NAME" --region "$AWS_REGION" \
  --query '{Logging:IsLogging,LastDelivery:LatestDeliveryTime}'

# ---------- 2. Publish a notice (each upload creates a new immutable version) ----------
aws s3 cp ./notices/mkt_whatsapp/hi/notice.json \
  "s3://${NOTICE_BUCKET}/notices/mkt_whatsapp/hi/notice.json" \
  --content-type "application/json; charset=utf-8" --region "$AWS_REGION"
aws s3 cp ./notices/mkt_whatsapp/hi/notice.html \
  "s3://${NOTICE_BUCKET}/notices/mkt_whatsapp/hi/notice.html" \
  --content-type "text/html; charset=utf-8" --region "$AWS_REGION"

# ---------- 3. List versions of a notice (the audit trail of what changed) ----------
aws s3api list-object-versions --bucket "$NOTICE_BUCKET" \
  --prefix "notices/mkt_whatsapp/hi/notice.json" --region "$AWS_REGION" \
  --query 'Versions[].{Version:VersionId,Latest:IsLatest,Modified:LastModified,Size:Size}' \
  --output table

# ---------- 4. Retrieve an exact historical version ----------
aws s3api get-object --bucket "$NOTICE_BUCKET" \
  --key "notices/mkt_whatsapp/hi/notice.json" \
  --version-id "$NOTICE_VERSION_ID" /tmp/notice-historic.json --region "$AWS_REGION"

# ---------- 5. Invalidate the CDN after publishing ----------
aws cloudfront create-invalidation --distribution-id "$CF_DISTRIBUTION_ID" \
  --paths "/notices/mkt_whatsapp/*"

# ---------- 6. Test language negotiation ----------
curl -s -o /dev/null -w "%{http_code} %{url_effective}\n" \
  -H "Accept-Language: ta-IN,ta;q=0.9,en;q=0.5" "https://${CF_DOMAIN}/notices/mkt_whatsapp/"
curl -s -o /dev/null -w "%{http_code}\n" \
  -H "Cookie: kk_lang=hi" "https://${CF_DOMAIN}/notices/mkt_whatsapp/"
curl -s -o /dev/null -w "%{http_code}\n" "https://${CF_DOMAIN}/notices/mkt_whatsapp/en/"

# ---------- 7. Read the notice-version flags the apps will see ----------
TOKEN="$(aws appconfigdata start-configuration-session \
  --application-identifier "$APPCONFIG_APP_ID" \
  --environment-identifier "$APPCONFIG_ENV_ID" \
  --configuration-profile-identifier "$APPCONFIG_PROFILE_ID" \
  --region "$AWS_REGION" --query InitialConfigurationToken --output text)"
aws appconfigdata get-latest-configuration --configuration-token "$TOKEN" \
  --region "$AWS_REGION" /tmp/notice-flags.json > /dev/null
cat /tmp/notice-flags.json

# ---------- 8. First-draft machine translation (a draft only; never publish unreviewed) ----------
aws translate translate-text --source-language-code en --target-language-code ta \
  --text "You can stop these messages at any time in Settings." \
  --region "$AWS_REGION" --query TranslatedText --output text
