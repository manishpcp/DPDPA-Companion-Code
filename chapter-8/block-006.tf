output "backup_vault_name" {
  description = "Name of the retention-controlled backup vault."
  value       = aws_backup_vault.this.name
}

output "backup_vault_arn" {
  description = "ARN of the vault (use as dr_vault_arn for a primary-Region instance)."
  value       = aws_backup_vault.this.arn
}

output "backup_plan_id" {
  description = "Backup plan ID, if created."
  value       = try(aws_backup_plan.this[0].id, null)
}

output "ttl_table_names" {
  description = "Names of DynamoDB tables created with TTL."
  value       = { for k, v in aws_dynamodb_table.ttl : k => v.name }
}

output "cohort_key_arns" {
  description = "Cohort key ARNs for crypto-shredding."
  value       = { for k, v in aws_kms_key.cohort : k => v.arn }
}

output "lifecycle_buckets" {
  description = "Buckets managed by this module's lifecycle configurations."
  value       = [for k, v in aws_s3_bucket_lifecycle_configuration.retention : v.bucket]
}
