# ---------- 0. Environment ----------
export AWS_REGION="${AWS_REGION:-ap-south-1}"
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)" || exit 1
export ACCOUNT_ID
echo "Checking account ${ACCOUNT_ID} in ${AWS_REGION}"

# ---------- 1. Identity: root, MFA and keys ----------
aws iam get-account-summary \
  --query 'SummaryMap.{RootMFA:AccountMFAEnabled,RootKeysPresent:AccountAccessKeysPresent,Users:Users}'

check_credential_report() (
  set -o pipefail
  umask 077

  local report_file report_state attempt
  report_file=$(mktemp) || return 1
  trap 'rm -f -- "$report_file"' EXIT

  for ((attempt = 1; attempt <= 15; attempt++)); do
    report_state=$(aws iam generate-credential-report --query State --output text) || return 1
    case "$report_state" in
      COMPLETE) break ;;
      STARTED|INPROGRESS)
        if (( attempt < 15 )); then sleep 2; fi
        ;;
      *)
        printf 'Unexpected IAM credential report state: %s\n' "$report_state" >&2
        return 1
        ;;
    esac
  done

  if [[ "$report_state" != COMPLETE ]]; then
    printf 'IAM credential report did not complete after 15 attempts.\n' >&2
    return 1
  fi

  aws iam get-credential-report --query Content --output text \
    | base64 -d > "$report_file" || return 1

  # Console users without MFA and users with active access keys.
  awk -F, '
    NR == 1 && $1 != "user" { exit 1 }
    NR > 1 && $4 == "true" && $8 == "false" { print "NO_MFA:", $1 }
    NR > 1 && ($9 == "true" || $14 == "true") { print "ACTIVE_KEY:", $1, $10, $15 }
    END { if (NR == 0) exit 1 }
  ' "$report_file"
)
check_credential_report || exit 1

# Policies granting full administrator access that are attached to users or roles
aws iam list-entities-for-policy --policy-arn "arn:aws:iam::aws:policy/AdministratorAccess" \
  --query '{Users:PolicyUsers[].UserName,Roles:PolicyRoles[].RoleName,Groups:PolicyGroups[].GroupName}'

# ---------- 2. External access analysis ----------
aws accessanalyzer list-analyzers --query 'analyzers[].{Name:name,Type:type,Status:status}'
ANALYZER_ARN="$(aws accessanalyzer list-analyzers --type ACCOUNT --query 'analyzers[0].arn' --output text)"
aws accessanalyzer list-findings-v2 --analyzer-arn "$ANALYZER_ARN" \
  --filter '{"status":{"eq":["ACTIVE"]}}' \
  --query 'findings[].{Type:resourceType,Resource:resource,Public:isPublic}' --output table

# ---------- 3. S3: public access, encryption, versioning, TLS-only ----------
aws s3control get-public-access-block --account-id "$ACCOUNT_ID" \
  --query 'PublicAccessBlockConfiguration'

for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text); do
  pol=$(aws s3api get-bucket-policy-status --bucket "$b" --query 'PolicyStatus.IsPublic' --output text 2>/dev/null || echo "no-policy")
  enc=$(aws s3api get-bucket-encryption --bucket "$b" \
        --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' \
        --output text 2>/dev/null || echo "none")
  ver=$(aws s3api get-bucket-versioning --bucket "$b" --query 'Status' --output text 2>/dev/null || echo "none")
  echo "bucket=${b} public_policy=${pol} sse=${enc} versioning=${ver}"
done

# ---------- 4. KMS: customer-managed key rotation ----------
for k in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do
  mgr=$(aws kms describe-key --key-id "$k" --query 'KeyMetadata.KeyManager' --output text)
  if [ "$mgr" = "CUSTOMER" ]; then
    rot=$(aws kms get-key-rotation-status --key-id "$k" --query 'KeyRotationEnabled' --output text 2>/dev/null || echo "n/a")
    echo "key=${k} rotation=${rot}"
  fi
done

# ---------- 5. Secrets without rotation ----------
aws secretsmanager list-secrets \
  --query 'SecretList[?RotationEnabled!=`true`].Name' --output text

# ---------- 6. Network: security groups open to the world ----------
aws ec2 describe-security-groups \
  --filters Name=ip-permission.cidr,Values=0.0.0.0/0 \
  --query 'SecurityGroups[].{Group:GroupId,Name:GroupName,Ports:IpPermissions[?contains(IpRanges[].CidrIp, `0.0.0.0/0`)].[FromPort,ToPort]}' \
  --output json

aws rds describe-db-instances \
  --query 'DBInstances[?PubliclyAccessible==`true`].DBInstanceIdentifier' --output text

# ---------- 7. Visibility baseline (architecture is in Chapter 24) ----------
aws cloudtrail describe-trails --include-shadow-trails \
  --query 'trailList[].{Name:Name,MultiRegion:IsMultiRegionTrail,Org:IsOrganizationTrail,Validation:LogFileValidationEnabled,KMS:KmsKeyId,Bucket:S3BucketName}'
aws guardduty list-detectors
aws configservice describe-configuration-recorder-status \
  --query 'ConfigurationRecordersStatus[].{Name:name,Recording:recording}'

# ---------- 8. Security Hub: standards and top open findings ----------
aws securityhub describe-hub --query '{Arn:HubArn,AutoEnable:AutoEnableControls}'
aws securityhub get-enabled-standards --query 'StandardsSubscriptions[].{Std:StandardsArn,Status:StandardsStatus}'
aws securityhub get-findings --max-items 25 \
  --filters '{"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"}],
              "RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}],
              "ComplianceStatus":[{"Value":"FAILED","Comparison":"EQUALS"}]}' \
  --query 'Findings[].{Control:Compliance.SecurityControlId,Title:Title,Type:Resources[0].Type}' --output table

# ---------- 9. Vulnerability coverage and backups ----------
aws inspector2 list-coverage-statistics --group-by RESOURCE_TYPE
aws backup list-backup-plans --query 'BackupPlansList[].{Name:BackupPlanName,Created:CreationDate}'

# ---------- 10. Organisation guardrails (run from the management or delegated account) ----------
aws organizations list-policies --filter SERVICE_CONTROL_POLICY \
  --query 'Policies[].{Name:Name,Aws:AwsManaged}'
