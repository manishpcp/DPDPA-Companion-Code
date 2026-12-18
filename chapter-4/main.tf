# ---------- stage1/main.tf (management account credentials) ----------
provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "org_parent_id" {
  type        = string
  description = "Root or OU ID. Supply as TF_VAR_org_parent_id."
}

variable "evidence_account_email" {
  type        = string
  description = "Unique root e-mail for the evidence account. Supply as TF_VAR_evidence_account_email."
}

module "programme_accounts" {
  source                 = "../modules/programme-accounts"
  parent_id              = var.org_parent_id
  evidence_account_email = var.evidence_account_email
  tags                   = { dp_programme = "dpdpa-readiness" }
}

output "evidence_account_id" {
  value = module.programme_accounts.evidence_account_id
}
