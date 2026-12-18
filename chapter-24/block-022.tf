output "config_rule_names" {
  description = "Map of short key to the deployed AWS Config rule name (use these in the control map)."
  value       = { for k, r in aws_config_config_rule.managed : k => r.name }
}

output "config_recorder_name" {
  value = aws_config_configuration_recorder.this.name
}
