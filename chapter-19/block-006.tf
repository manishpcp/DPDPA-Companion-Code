variable "aws_region" {
  description = "Primary region. ap-south-1 (Mumbai) or ap-south-2 (Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "alert_email" {
  type    = string
  default = ""
}

provider "aws" {
  region = var.aws_region
}

module "exemption_register" {
  source       = "../modules/exemption-register"
  name_prefix  = "kiranakart"
  alert_email  = var.alert_email
  scan_regions = [var.aws_region, "ap-south-2"]

  tags = {
    "dpdp:owner" = "privacy-office"
  }
}

output "register_table" {
  value = module.exemption_register.register_table_name
}

output "evidence_bucket" {
  value = module.exemption_register.evidence_bucket_name
}
