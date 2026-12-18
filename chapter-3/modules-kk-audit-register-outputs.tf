output "framework_id" {
  description = "Audit Manager custom framework ID."
  value       = aws_auditmanager_framework.register.id
}

output "control_ids" {
  description = "Map of obligation ID to Audit Manager control ID."
  value       = { for id, c in aws_auditmanager_control.obligation : id => c.id }
}

output "conformance_pack_name" {
  description = "Conformance pack name, if deployed."
  value       = try(aws_config_conformance_pack.register[0].name, null)
}

output "register_sha256" {
  description = "SHA-256 of the register file used for this apply. Store with the evidence."
  value       = filesha256(var.register_file)
}
