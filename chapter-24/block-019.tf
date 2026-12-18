output "trail_arn" {
  value = aws_cloudtrail.org.arn
}

output "audit_role_arn" {
  value = aws_iam_role.audit_read.arn
}

output "lake_event_data_store_arn" {
  value = var.enable_lake ? aws_cloudtrail_event_data_store.org[0].arn : null
}
