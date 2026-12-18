output "programme_ou_id" {
  description = "ID of the programme OU."
  value       = aws_organizations_organizational_unit.programme.id
}

output "evidence_account_id" {
  description = "ID of the evidence and reporting account."
  value       = aws_organizations_account.evidence.id
}
