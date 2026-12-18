# Who is invoking models (principals and Regions)? EDS_ID = CloudTrail Lake event data store
aws cloudtrail start-query --region "$AWS_REGION" --query-statement \
 "SELECT userIdentity.arn, awsRegion, eventName, count(*) AS calls FROM ${EDS_ID} \
  WHERE eventSource = 'bedrock.amazonaws.com' AND eventTime > '2027-05-01 00:00:00' \
  GROUP BY userIdentity.arn, awsRegion, eventName ORDER BY calls DESC"

# Provisioned AI assets
aws sagemaker list-endpoints --region "$AWS_REGION" --query 'Endpoints[].EndpointName'
aws sagemaker list-model-package-groups --region "$AWS_REGION" --query 'ModelPackageGroupSummaryList[].ModelPackageGroupName'
aws bedrock list-custom-models --region "$AWS_REGION" --query 'modelSummaries[].modelName'
aws bedrock-agent list-knowledge-bases --region "$AWS_REGION" --query 'knowledgeBaseSummaries[].{id:knowledgeBaseId,name:name}'

# Shadow AI: DNS queries to AI endpoints (Route 53 Resolver query logs in CloudWatch Logs Insights).
# Maintain AI_DOMAIN_REGEX in your own config; list domains from your approved/blocked catalogue.
aws logs start-query --region "$AWS_REGION" --log-group-name "$RESOLVER_LOG_GROUP" \
  --start-time "$(date -d '-30 days' +%s)" --end-time "$(date +%s)" \
  --query-string "fields @timestamp, srcids.instance, query_name | filter query_name like /${AI_DOMAIN_REGEX}/ | stats count(*) as hits by srcids.instance, query_name | sort hits desc"
