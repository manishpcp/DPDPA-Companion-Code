output "sns_topic_arn" {
  value = aws_sns_topic.breach.arn
}

output "state_machine_arn" {
  value = aws_sfn_state_machine.breach.arn
}

output "response_plan_arn" {
  value = aws_ssmincidents_response_plan.breach.arn
}

output "evidence_bucket" {
  value = aws_s3_bucket.evidence.id
}

output "evidence_kms_key_arn" {
  value = aws_kms_key.breach.arn
}
