output "tag_policy_id" {
  description = "ID of the DPDPA tag policy, if created."
  value       = try(aws_organizations_policy.tag_policy[0].id, null)
}

output "scp_id" {
  description = "ID of the SCP, if created."
  value       = try(aws_organizations_policy.require_tags_scp[0].id, null)
}

output "config_rule_name" {
  description = "Name of the Config rule, if created."
  value       = try(aws_config_config_rule.required_dp_tags[0].name, null)
}
