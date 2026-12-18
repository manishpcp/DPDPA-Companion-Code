#!/usr/bin/env bash
# Residency audit one-liners. Run with read-only credentials in each workload account.
set -euo pipefail
IFS=',' read -r -a APPROVED <<< "${APPROVED_REGIONS}"

# 1. Which Regions are enabled in this account?
aws ec2 describe-regions --all-regions \
  --query 'Regions[].{Region:RegionName,Status:OptInStatus}' --output table

# 2. Which SCPs exist, and where are they attached? (run in the management account)
aws organizations list-policies --filter SERVICE_CONTROL_POLICY \
  --query 'Policies[].{Name:Name,Id:Id}' --output table

# 3. Buckets and their Regions
for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text); do
  loc=$(aws s3api get-bucket-location --bucket "$b" \
        --query 'LocationConstraint' --output text 2>/dev/null || echo "unknown")
  echo "${b} ${loc}"
done

# 4. Replication rules and their destinations
for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text); do
  aws s3api get-bucket-replication --bucket "$b" \
    --query 'ReplicationConfiguration.Rules[].{Id:ID,Status:Status,Dest:Destination.Bucket,Kms:Destination.EncryptionConfiguration.ReplicaKmsKeyID}' \
    --output json 2>/dev/null | jq --arg b "$b" 'select(. != null) | {bucket:$b, rules:.}' || true
done

# 5. Multi-Region KMS keys (should normally be none for personal data)
for k in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do
  aws kms describe-key --key-id "$k" \
    --query 'KeyMetadata.{Key:KeyId,MultiRegion:MultiRegion,Replicas:MultiRegionConfiguration.ReplicaKeys[].Region}' \
    --output json
done | jq -s '[.[] | select(.MultiRegion == true)]'

# 6. DynamoDB global table replicas
for t in $(aws dynamodb list-tables --query 'TableNames[]' --output text); do
  aws dynamodb describe-table --table-name "$t" \
    --query 'Table.{Table:TableName,Replicas:Replicas[].RegionName}' --output json
done | jq -s '[.[] | select(.Replicas != null)]'

# 7. Secrets Manager replica Regions
for s in $(aws secretsmanager list-secrets --query 'SecretList[].ARN' --output text); do
  aws secretsmanager describe-secret --secret-id "$s" \
    --query '{Secret:Name,Replicas:ReplicationStatus[].Region}' --output json
done | jq -s '[.[] | select(.Replicas != null)]'

# 8. ECR replication destinations
aws ecr describe-registry \
  --query 'replicationConfiguration.rules[].destinations[].region' --output text

# 9. AWS Backup copy actions (destination vault Regions are in the ARN)
for p in $(aws backup list-backup-plans --query 'BackupPlansList[].BackupPlanId' --output text); do
  aws backup get-backup-plan --backup-plan-id "$p" \
    --query 'BackupPlan.Rules[].CopyActions[].DestinationBackupVaultArn' --output text
done

# 10. VPC endpoints (private paths to S3, KMS, STS, Bedrock)
aws ec2 describe-vpc-endpoints \
  --query 'VpcEndpoints[].{Id:VpcEndpointId,Service:ServiceName,Type:VpcEndpointType,State:State}' \
  --output table

# 11. Bedrock: where could a system-defined inference profile route requests?
aws bedrock list-inference-profiles --type-equals SYSTEM_DEFINED \
  --query 'inferenceProfileSummaries[].{Id:inferenceProfileId,Regions:models[].modelArn}' \
  --output json | jq -r '.[] | "\(.Id) -> \([.Regions[] | split(":")[3]] | unique | join(","))"'

# 12. CloudTrail: enable S3 data events for personal-data buckets (advanced selectors)
aws cloudtrail put-event-selectors --trail-name "${TRAIL_NAME}" \
  --advanced-event-selectors '[
    {"Name":"S3 data events for tagged buckets",
     "FieldSelectors":[
       {"Field":"eventCategory","Equals":["Data"]},
       {"Field":"resources.type","Equals":["AWS::S3::Object"]}]}]'

# 13. CloudTrail: who set up replication or replicas recently?
for ev in PutReplicationConfiguration CreateTableReplica ReplicateKey ReplicateSecretToRegions; do
  aws cloudtrail lookup-events \
    --lookup-attributes AttributeKey=EventName,AttributeValue="$ev" \
    --max-results 20 \
    --query 'Events[].{Time:EventTime,User:Username,Event:EventName}' --output table
done

# 14. Macie: classification findings in the Region
aws macie2 get-macie-session --query 'status' --output text
aws macie2 list-findings --max-results 25 --output json
