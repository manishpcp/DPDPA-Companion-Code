output "name_prefix" {
  value = local.name_prefix
}

output "common_tags" {
  value = local.common_tags
}

output "region_in_policy" {
  value = local.region_in_policy
}

output "account_id_present" {
  description = "True when credentials resolve to an account. The ID itself is deliberately not exposed."
  value       = data.aws_caller_identity.current.account_id != ""
}
