output "evidence_bucket_name" {
  value = aws_s3_bucket.evidence.id
}

output "function_name" {
  value = aws_lambda_function.collector.function_name
}

output "alert_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "aggregator_name" {
  value = aws_config_configuration_aggregator.org.name
}
