output "log_bucket_name" {
  value = module.log_archive.bucket_name
}

output "log_kms_key_arn" {
  value = module.log_archive.kms_key_arn
}

output "trail_arn" {
  value = module.org_trail.trail_arn
}

output "evidence_bucket_name" {
  value = module.evidence_collector.evidence_bucket_name
}

output "collector_function_name" {
  value = module.evidence_collector.function_name
}

output "scp_policy_ids" {
  value = module.scp_guardrails.policy_ids
}
