output "evidence_bucket_name" {
  description = "Name of the evidence bucket."
  value       = aws_s3_bucket.evidence.id
}

output "evidence_kms_key_arn" {
  description = "ARN of the KMS key protecting the evidence bucket."
  value       = aws_kms_key.evidence.arn
}
