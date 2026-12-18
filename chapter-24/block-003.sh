#!/usr/bin/env bash
# DPDPA landing zone bootstrap (run once, from the Organizations management account).
# Creates: OU skeleton, SCP policy type, trusted service access, Terraform state bucket + key,
# backend.hcl and ou_ids.auto.tfvars.json. Idempotent. Use --dry-run to print the write commands.
set -euo pipefail

DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

AWS_REGION="${AWS_REGION:-ap-south-1}"
NAME_PREFIX="${NAME_PREFIX:-dpdp}"
OUT_DIR="${OUT_DIR:-./terraform}"
ALLOWED_REGIONS="${ALLOWED_REGIONS:-ap-south-1 ap-south-2}"
SERVICES=(
  cloudtrail.amazonaws.com config.amazonaws.com config-multiaccountsetup.amazonaws.com
  guardduty.amazonaws.com macie.amazonaws.com securityhub.amazonaws.com
  access-analyzer.amazonaws.com ram.amazonaws.com
)
OUS=(Security Data Workloads Sandbox)
export AWS_DEFAULT_REGION="$AWS_REGION"

log() { printf '[bootstrap] %s\n' "$*"; }
die() { printf '[bootstrap] ERROR: %s\n' "$*" >&2; exit 1; }
run() { if (( DRY_RUN )); then printf '[dry-run] %s\n' "$*"; else "$@"; fi; }

# ---- 1. Preconditions -------------------------------------------------------------------
for tool in aws jq; do command -v "$tool" >/dev/null || die "$tool is required"; done
[[ " $ALLOWED_REGIONS " == *" $AWS_REGION "* ]] || die "AWS_REGION=$AWS_REGION is not in ALLOWED_REGIONS ($ALLOWED_REGIONS)"

CALLER_ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
ORG_JSON="$(aws organizations describe-organization --query Organization --output json)" \
  || die "Cannot describe the organization. Run from the management account with organizations:* access."
MGMT_ACCOUNT="$(jq -r '.MasterAccountId' <<<"$ORG_JSON")"
[[ "$CALLER_ACCOUNT" == "$MGMT_ACCOUNT" ]] || die "Run this from the management account ($MGMT_ACCOUNT), not $CALLER_ACCOUNT"
[[ "$(jq -r '.FeatureSet' <<<"$ORG_JSON")" == "ALL" ]] || die "Organization must have all features enabled"
log "Management account verified; region $AWS_REGION"

# ---- 2. SCP policy type and trusted service access ----------------------------------------
ROOT_ID="$(aws organizations list-roots --query 'Roots[0].Id' --output text)"
if [[ "$(aws organizations list-roots --query 'Roots[0].PolicyTypes[?Type==`SERVICE_CONTROL_POLICY`].Status | [0]' --output text)" != "ENABLED" ]]; then
  run aws organizations enable-policy-type --root-id "$ROOT_ID" --policy-type SERVICE_CONTROL_POLICY >/dev/null
  log "Enabled SCP policy type"
fi
for svc in "${SERVICES[@]}"; do
  run aws organizations enable-aws-service-access --service-principal "$svc" || log "Could not enable $svc (may already be enabled)"
done

# ---- 3. OU skeleton (idempotent) ----------------------------------------------------------
declare -A OU_ID
for ou in "${OUS[@]}"; do
  existing="$(aws organizations list-organizational-units-for-parent --parent-id "$ROOT_ID" \
    --query "OrganizationalUnits[?Name=='${ou}'].Id | [0]" --output text)"
  if [[ "$existing" == "None" || -z "$existing" ]]; then
    if (( DRY_RUN )); then
      existing="ou-dryrun-${ou,,}"
      printf '[dry-run] aws organizations create-organizational-unit --parent-id %s --name %s\n' "$ROOT_ID" "$ou"
    else
      existing="$(aws organizations create-organizational-unit --parent-id "$ROOT_ID" --name "$ou" \
        --query 'OrganizationalUnit.Id' --output text)"
    fi
    log "Created OU $ou ($existing)"
  fi
  OU_ID["${ou,,}"]="$existing"
done

# ---- 4. Terraform state: India-only KMS key + versioned, private bucket -----------------------
STATE_BUCKET="${NAME_PREFIX}-tfstate-${MGMT_ACCOUNT}-${AWS_REGION}"
KEY_ALIAS="alias/${NAME_PREFIX}-tfstate"
KEY_ARN="$(aws kms describe-key --key-id "$KEY_ALIAS" --query KeyMetadata.Arn --output text 2>/dev/null || true)"
if [[ -z "$KEY_ARN" ]]; then
  if (( DRY_RUN )); then
    KEY_ARN="arn:aws:kms:${AWS_REGION}:${MGMT_ACCOUNT}:key/dry-run"
    printf '[dry-run] aws kms create-key + create-alias %s + enable-key-rotation\n' "$KEY_ALIAS"
  else
    KEY_ID="$(aws kms create-key --description "${NAME_PREFIX} Terraform state (single-Region, India)" \
      --query KeyMetadata.KeyId --output text)"
    aws kms create-alias --alias-name "$KEY_ALIAS" --target-key-id "$KEY_ID"
    aws kms enable-key-rotation --key-id "$KEY_ID"
    KEY_ARN="$(aws kms describe-key --key-id "$KEY_ID" --query KeyMetadata.Arn --output text)"
  fi
fi
if ! aws s3api head-bucket --bucket "$STATE_BUCKET" 2>/dev/null; then
  run aws s3api create-bucket --bucket "$STATE_BUCKET" --create-bucket-configuration "LocationConstraint=${AWS_REGION}"
fi
run aws s3api put-public-access-block --bucket "$STATE_BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
run aws s3api put-bucket-versioning --bucket "$STATE_BUCKET" --versioning-configuration Status=Enabled
run aws s3api put-bucket-encryption --bucket "$STATE_BUCKET" --server-side-encryption-configuration \
  "{\"Rules\":[{\"ApplyServerSideEncryptionByDefault\":{\"SSEAlgorithm\":\"aws:kms\",\"KMSMasterKeyID\":\"${KEY_ARN}\"},\"BucketKeyEnabled\":true}]}"

# ---- 5. Generated Terraform inputs ----------------------------------------------------------
mkdir -p "$OUT_DIR"
if (( DRY_RUN )); then
  log "Dry run: would write $OUT_DIR/backend.hcl and $OUT_DIR/ou_ids.auto.tfvars.json"
else
  cat > "${OUT_DIR}/backend.hcl" <<HCL
bucket       = "${STATE_BUCKET}"
key          = "landing-zone/terraform.tfstate"
region       = "${AWS_REGION}"
encrypt      = true
kms_key_id   = "${KEY_ARN}"
use_lockfile = true   # requires Terraform >= 1.10; otherwise add a DynamoDB lock table
HCL
  jq -n --arg s "${OU_ID[security]}" --arg d "${OU_ID[data]}" --arg w "${OU_ID[workloads]}" --arg x "${OU_ID[sandbox]}" \
    '{ou_ids: {security: $s, data: $d, workloads: $w, sandbox: $x}}' > "${OUT_DIR}/ou_ids.auto.tfvars.json"
fi

cat <<NEXT

Next steps
  1. Create (or vend) the security and log-archive accounts and place them in the Security OU.
  2. In ${OUT_DIR}: terraform init -backend-config=backend.hcl
  3. terraform plan -var log_archive_account_id=<id> -var security_account_id=<id>
  4. Apply only through the approved pipeline (see .github/workflows/terraform.yml).
  5. Register delegated administrators (GuardDuty, Macie, Security Hub, Config) to the security account.
NEXT
