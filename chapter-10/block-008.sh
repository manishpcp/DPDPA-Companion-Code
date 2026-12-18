# Raise a manual breach report into the pipeline (any employee can be given this via a form or CLI)
aws events put-events --entries "[{\"Source\":\"custom.privacy\",\"DetailType\":\"PersonalDataBreachReport\",\"Detail\":\"{\\\"title\\\":\\\"Suspected exposed bucket\\\",\\\"severity\\\":\\\"HIGH\\\",\\\"awareness_time\\\":\\\"${AWARENESS_ISO}\\\"}\"}]"

# Credential leak: deactivate a key and revoke older role sessions
aws iam update-access-key --user-name "${COMPROMISED_USER}" --access-key-id "${COMPROMISED_KEY_ID}" --status Inactive
aws iam put-role-policy --role-name "${COMPROMISED_ROLE}" --policy-name RevokeOlderSessions --policy-document \
 "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"*\",\"Resource\":\"*\",\"Condition\":{\"DateLessThan\":{\"aws:TokenIssueTime\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}}]}"

# Compromised instance: snapshot, then isolate
aws ec2 create-snapshots --instance-specification "InstanceId=${INSTANCE_ID}" \
  --description "${INCIDENT_ID} forensic snapshot" \
  --tag-specifications "ResourceType=snapshot,Tags=[{Key=incident,Value=${INCIDENT_ID}}]"
aws ec2 modify-instance-attribute --instance-id "${INSTANCE_ID}" --groups "${ISOLATION_SG_ID}"

# Test the state machine with a sample event
aws stepfunctions start-execution --state-machine-arn "${STATE_MACHINE_ARN}" --input "file://sample-event.json"
