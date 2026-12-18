variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "org_short_name" {
  description = "Globally unique suffix for the evidence bucket."
  type        = string
}

module "evidence_vault" {
  source           = "./modules/evidence-vault"
  aws_region       = var.aws_region
  bucket_suffix    = var.org_short_name
  object_lock_mode = "GOVERNANCE" # switch to COMPLIANCE only after Legal sign-off
}
