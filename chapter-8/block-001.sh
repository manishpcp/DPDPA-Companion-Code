#!/usr/bin/env bash
# retention-audit.sh : read-only audit of lifecycle, TTL, backup and key coverage.
set -uo pipefail

export AWS_REGION="${AWS_REGION:-ap-south-1}"
export AWS_DEFAULT_REGION="${AWS_REGION}"
SNAPSHOT_MAX_DAYS="${SNAPSHOT_MAX_DAYS:-90}"       # manual snapshots older than this are findings
BACKUP_MAX_DAYS="${BACKUP_MAX_DAYS:-90}"           # recovery points older than this are findings
NAME_PREFIX="${NAME_PREFIX:-dpdpa}"
CUTOFF_SNAP="$(date -u -d "-${SNAPSHOT_MAX_DAYS} days" +%Y-%m-%dT%H:%M:%SZ)"
CUTOFF_BKP="$(date -u -d "-${BACKUP_MAX_DAYS} days" +%Y-%m-%dT%H:%M:%SZ)"

echo "### 1. S3: buckets with no lifecycle expiry (region ${AWS_REGION})"
for b in $(aws s3api list-buckets --bucket-region "${AWS_REGION}" --query 'Buckets[].Name' --output text); do
  tags="$(aws s3api get-bucket-tagging --bucket "$b" \
          --query "TagSet[?Key=='data_class'||Key=='purpose'].[Key,Value]" --output text 2>/dev/null | tr '\t\n' '= ')"
  ver="$(aws s3api get-bucket-versioning --bucket "$b" --query Status --output text 2>/dev/null)"
  lock="$(aws s3api get-object-lock-configuration --bucket "$b" \
          --query 'ObjectLockConfiguration.ObjectLockEnabled' --output text 2>/dev/null || true)"
  if cfg="$(aws s3api get-bucket-lifecycle-configuration --bucket "$b" 2>/dev/null)"; then
    echo "$cfg" | jq -r --arg b "$b" --arg v "${ver:-None}" '
      if ([.Rules[] | select(.Status=="Enabled" and (has("Expiration") or has("NoncurrentVersionExpiration")))] | length) == 0
      then "NO_EXPIRY_RULE bucket=\($b) versioning=\($v)" else empty end'
  else
    echo "NO_LIFECYCLE bucket=${b} versioning=${ver:-None} tags=[${tags}]"
  fi
  [ "${lock}" = "Enabled" ] && echo "OBJECT_LOCK bucket=${b} (confirm legal basis recorded in schedule)"
done

echo "### 2. DynamoDB: tables without TTL"
for t in $(aws dynamodb list-tables --query 'TableNames[]' --output text); do
  st="$(aws dynamodb describe-time-to-live --table-name "$t" \
        --query 'TimeToLiveDescription.TimeToLiveStatus' --output text)"
  [ "${st}" = "ENABLED" ] || echo "NO_TTL table=${t} status=${st}"
done

echo "### 3. RDS / Aurora: backup retention and old manual snapshots"
aws rds describe-db-instances \
  --query 'DBInstances[].[DBInstanceIdentifier,BackupRetentionPeriod]' --output text \
  | awk '{printf "RDS_BACKUP_RETENTION instance=%s days=%s\n",$1,$2}'
aws rds describe-db-snapshots --snapshot-type manual \
  --query "DBSnapshots[?SnapshotCreateTime<='${CUTOFF_SNAP}'].[DBSnapshotIdentifier,SnapshotCreateTime]" \
  --output text | awk '{printf "OLD_MANUAL_SNAPSHOT id=%s created=%s\n",$1,$2}'
aws rds describe-db-cluster-snapshots --snapshot-type manual \
  --query "DBClusterSnapshots[?SnapshotCreateTime<='${CUTOFF_SNAP}'].[DBClusterSnapshotIdentifier,SnapshotCreateTime]" \
  --output text | awk '{printf "OLD_MANUAL_CLUSTER_SNAPSHOT id=%s created=%s\n",$1,$2}'

echo "### 4. AWS Backup: plan lifecycles, vault locks, old recovery points"
for pid in $(aws backup list-backup-plans --query 'BackupPlansList[].BackupPlanId' --output text); do
  aws backup get-backup-plan --backup-plan-id "$pid" \
    --query 'BackupPlan.{plan:BackupPlanName,rules:Rules[].{rule:RuleName,deleteAfterDays:Lifecycle.DeleteAfterDays,coldAfterDays:Lifecycle.MoveToColdStorageAfterDays}}' \
    --output json | jq -c '.'
done
for v in $(aws backup list-backup-vaults --query 'BackupVaultList[].BackupVaultName' --output text); do
  old="$(aws backup list-recovery-points-by-backup-vault --backup-vault-name "$v" \
         --by-created-before "${CUTOFF_BKP}" --query 'RecoveryPoints[].RecoveryPointArn' --output text | wc -w)"
  lockinfo="$(aws backup describe-backup-vault --backup-vault-name "$v" \
              --query '[Locked,MinRetentionDays,MaxRetentionDays]' --output text)"
  echo "VAULT name=${v} recovery_points_older_than_${BACKUP_MAX_DAYS}d=${old} lock(locked,min,max)=${lockinfo}"
done

echo "### 5. KMS: cohort keys (crypto-shredding) state"
for a in $(aws kms list-aliases \
           --query "Aliases[?starts_with(AliasName,'alias/${NAME_PREFIX}-cohort')].AliasName" --output text); do
  aws kms describe-key --key-id "$a" \
    --query 'KeyMetadata.[KeyId,KeyState,Enabled,DeletionDate]' --output text \
    | awk -v a="$a" '{printf "COHORT_KEY alias=%s id=%s state=%s enabled=%s deletion=%s\n",a,$1,$2,$3,$4}'
done
