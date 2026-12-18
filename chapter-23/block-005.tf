output "guardrail_id"        { value = aws_bedrock_guardrail.support.guardrail_id }
output "guardrail_version"   { value = aws_bedrock_guardrail_version.support.version }
output "log_bucket"          { value = aws_s3_bucket.logs.id }
output "log_group"           { value = aws_cloudwatch_log_group.invocations.name }
output "kms_key_arn"         { value = aws_kms_key.ai.arn }
output "bedrock_endpoint_id" { value = aws_vpc_endpoint.bedrock_runtime.id }
output "guarded_invoke_policy_arn" { value = aws_iam_policy.guarded_invoke.arn }
