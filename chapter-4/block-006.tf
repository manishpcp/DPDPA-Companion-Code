resource "aws_organizations_organizational_unit" "programme" {
  name      = var.ou_name
  parent_id = var.parent_id
  tags      = var.tags
}

resource "aws_organizations_account" "evidence" {
  name              = var.evidence_account_name
  email             = var.evidence_account_email
  parent_id         = aws_organizations_organizational_unit.programme.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = false
  tags              = var.tags

  lifecycle {
    # Accounts are hard to remove. Guard against accidental destroy.
    prevent_destroy = true
    ignore_changes  = [role_name]
  }
}

# Optional: delegate Security Hub administration. Security Hub must already be
# enabled in the management account and trusted service access must be on.
resource "aws_securityhub_organization_admin_account" "this" {
  count            = var.security_hub_admin_account_id != "" ? 1 : 0
  admin_account_id = var.security_hub_admin_account_id
}
