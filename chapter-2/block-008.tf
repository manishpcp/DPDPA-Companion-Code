provider "aws" {
  region = var.aws_region   # default ap-south-1; credentials from env or profile
}

variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "org_target_id" {
  type        = string
  description = "Root, OU or account ID supplied at plan time (TF_VAR_org_target_id)."
}

module "dpdpa_tagging" {
  source = "./modules/dpdpa-tagging"

  policy_target_id        = var.org_target_id
  enforced_resource_types = []      # report-only first
  enable_scp              = false   # enable after pilot
}
