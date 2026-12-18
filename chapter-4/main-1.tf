# ---------- stage2/main.tf (assumes a role into the new evidence account) ----------
variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "evidence_account_id" {
  type        = string
  description = "Output of stage 1. Supply as TF_VAR_evidence_account_id."
}

variable "evidence_bucket_name" {
  type        = string
  description = "Globally unique bucket name. Supply as TF_VAR_evidence_bucket_name."
}

variable "alert_emails" {
  type    = list(string)
  default = []
}

provider "aws" {
  region = var.aws_region

  assume_role {
    role_arn = "arn:aws:iam::${var.evidence_account_id}:role/OrganizationAccountAccessRole"
  }
}

module "programme_evidence" {
  source               = "../modules/programme-evidence"
  evidence_bucket_name = var.evidence_bucket_name
  alert_emails         = var.alert_emails
  tags                 = { dp_programme = "dpdpa-readiness" }
}
