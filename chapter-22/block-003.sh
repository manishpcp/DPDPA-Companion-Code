#!/usr/bin/env bash
# Evidence and framework commands. Use least-privilege roles; review outputs before sharing.
set -euo pipefail

# 1. Audit Manager: list prebuilt (standard) frameworks available in this Region
aws auditmanager list-assessment-frameworks --framework-type Standard \
  --query 'frameworkMetadataList[].{Name:name,Id:id}' --output table

# 2. Audit Manager: create a custom control backed by an AWS Config managed rule
cat > /tmp/ucl-log-01-sources.json <<'EOF'
[{
  "sourceName": "CloudWatch log group retention rule",
  "sourceSetUpOption": "System_Controls_Mapping",
  "sourceType": "AWS_Config",
  "sourceKeyword": {
    "keywordInputType": "SELECT_FROM_LIST",
    "keywordValue": "CW_LOGGROUP_RETENTION_PERIOD_CHECK"
  }
}]
EOF
aws auditmanager create-control \
  --name "UCL-LOG-01 Log retention (CERT-In 180 days, ISO 27001 A.8.15)" \
  --control-mapping-sources file:///tmp/ucl-log-01-sources.json

# 3. Audit Manager: create a custom framework from a JSON file of control sets
#    ([{"name":"LOG","controls":[{"id":"<control-id>"}]}])
aws auditmanager create-assessment-framework \
  --name "${FRAMEWORK_NAME}" \
  --control-sets "file://${FRAMEWORK_FILE}"

# 4. Config: deploy and inspect a conformance pack from a template
aws configservice put-conformance-pack \
  --conformance-pack-name "${CONFORMANCE_PACK_NAME}" \
  --template-body "file://${PACK_TEMPLATE_FILE}"
aws configservice describe-conformance-pack-status \
  --conformance-pack-names "${CONFORMANCE_PACK_NAME}"
aws configservice get-conformance-pack-compliance-summary \
  --conformance-pack-names "${CONFORMANCE_PACK_NAME}"

# 5. Config: list non-compliant rules in the pack
aws configservice get-conformance-pack-compliance-details \
  --conformance-pack-name "${CONFORMANCE_PACK_NAME}" \
  --filters ComplianceType=NON_COMPLIANT \
  --query 'ConformancePackRuleEvaluationResults[].{Rule:EvaluationResultIdentifier.EvaluationResultQualifier.ConfigRuleName,Resource:EvaluationResultIdentifier.EvaluationResultQualifier.ResourceId}' \
  --output table

# 6. Security Hub: which standards exist, and which are enabled?
aws securityhub describe-standards \
  --query 'Standards[].{Name:Name,Arn:StandardsArn}' --output table
aws securityhub get-enabled-standards \
  --query 'StandardsSubscriptions[].{Arn:StandardsArn,Status:StandardsStatus}' --output table

# 7. Security Hub: enable the Foundational Security Best Practices standard
aws securityhub batch-enable-standards --standards-subscription-requests \
  "StandardsArn=arn:aws:securityhub:${AWS_REGION}::standards/aws-foundational-security-best-practices/v/1.0.0"

# 8. Security Hub: aggregate findings only across Indian Regions
#    (run in the chosen aggregation Region; verify linking-mode semantics)
aws securityhub create-finding-aggregator \
  --region-linking-mode SPECIFIED_REGIONS --regions "${LINKED_REGION}"

# 9. Security Hub: count failed controls by severity
aws securityhub get-findings \
  --filters '{"ComplianceStatus":[{"Value":"FAILED","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' \
  --max-items 200 \
  --query 'Findings[].Severity.Label' --output text | tr '\t' '\n' | sort | uniq -c

# 10. Artifact: list available reports (metadata only; the Artifact API is served from us-east-1,
#     so keep personal data out of any parameters)
aws artifact list-reports --region us-east-1 \
  --query 'reports[].{Id:id,Name:name,Version:version,State:state}' --output table

# 11. CERT-In: log groups whose retention is shorter than 180 days
#     (log groups with no retention setting keep logs indefinitely and are not listed)
aws logs describe-log-groups \
  --query 'logGroups[?retentionInDays < `180`].{Name:logGroupName,Days:retentionInDays}' \
  --output table

# 12. CERT-In: trail integrity and coverage
aws cloudtrail describe-trails \
  --query 'trailList[].{Name:Name,Validation:LogFileValidationEnabled,MultiRegion:IsMultiRegionTrail,Bucket:S3BucketName}' \
  --output table

# 13. CERT-In: confirm time sources on tagged instances (set the tag key and value first)
aws ssm send-command --document-name "AWS-RunShellScript" \
  --targets "Key=tag:${TARGET_TAG_KEY},Values=${TARGET_TAG_VALUE}" \
  --parameters 'commands=["chronyc sources -n","chronyc tracking"]' \
  --query 'Command.CommandId' --output text

# 14. Evidence: archive today's compliance summary into the Object Lock bucket
aws configservice get-conformance-pack-compliance-summary \
  --conformance-pack-names "${CONFORMANCE_PACK_NAME}" --output json \
  | aws s3 cp - "s3://${EVIDENCE_BUCKET}/conformance/$(date -u +%Y%m%dT%H%M%SZ).json"
