output "policy_ids" {
  value = {
    region_lock               = aws_organizations_policy.region_lock.id
    protect_security_services = aws_organizations_policy.protect_security_services.id
    data_protection           = aws_organizations_policy.data_protection.id
    sandbox_exfiltration      = aws_organizations_policy.sandbox_exfiltration.id
  }
}
