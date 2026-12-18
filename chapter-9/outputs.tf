output "data_key_arns" {
  description = "Customer-managed data key ARNs by name."
  value       = { for name, key in aws_kms_key.data : name => key.arn }
}

output "org_trail_name" {
  value = var.enable_org_services ? aws_cloudtrail.org[0].name : null
}

output "org_trail_bucket" {
  value = var.enable_org_services ? aws_s3_bucket.trail[0].id : null
}

output "guardrail_policy_id" {
  value = var.enable_org_services ? aws_organizations_policy.guardrails[0].id : null
}
