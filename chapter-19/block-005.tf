output "register_table_name" {
  value = aws_dynamodb_table.register.name
}

output "register_table_arn" {
  value = aws_dynamodb_table.register.arn
}

output "evidence_bucket_name" {
  value = aws_s3_bucket.evidence.id
}

output "alert_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "kms_key_arn" {
  value = aws_kms_key.register.arn
}

output "investigator_policy_arn" {
  value = var.case_bucket_arn == "" ? null : aws_iam_policy.investigator[0].arn
}
