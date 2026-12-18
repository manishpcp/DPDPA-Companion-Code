output "evidence_bucket" {
  value = aws_s3_bucket.evidence.id
}

output "evidence_kms_key_id" {
  value = aws_kms_key.vault.key_id
}

output "management_event_data_store_id" {
  value = aws_cloudtrail_event_data_store.management.id
}

output "evidence_data_event_data_store_id" {
  value = aws_cloudtrail_event_data_store.evidence_data.id
}

output "assembler_policy_arn" {
  value = aws_iam_policy.assembler.arn
}
