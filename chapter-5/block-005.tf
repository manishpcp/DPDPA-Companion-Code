output "results_bucket" {
  description = "Bucket receiving exported Macie classification results."
  value       = aws_s3_bucket.results.bucket
}

output "results_kms_key_arn" {
  description = "KMS key protecting exported results."
  value       = aws_kms_key.results.arn
}

output "custom_data_identifier_ids" {
  description = "Map of custom identifier keys to Macie IDs."
  value       = { for k, v in aws_macie2_custom_data_identifier.this : k => v.id }
}

output "classification_job_id" {
  description = "ID of the discovery job, if created."
  value       = try(aws_macie2_classification_job.this[0].id, null)
}
