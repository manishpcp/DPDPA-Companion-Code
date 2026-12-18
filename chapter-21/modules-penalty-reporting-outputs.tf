output "reporting_bucket" {
  value = aws_s3_bucket.reporting.id
}

output "athena_workgroup" {
  value = aws_athena_workgroup.risk.name
}

output "glue_database" {
  value = aws_glue_catalog_database.risk.name
}

output "heatmap_upload_location" {
  description = "Where the Python model's CSV uploads must land."
  value       = local.results_location
}

output "cur_report_name" {
  value = var.enable_cur ? aws_cur_report_definition.this[0].report_name : null
}
