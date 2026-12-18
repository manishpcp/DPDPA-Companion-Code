provider "aws" {
  region = var.aws_region
}

module "breach_alert_pipeline" {
  source                  = "./modules/breach-alert-pipeline"
  aws_region              = var.aws_region
  name_prefix             = var.name_prefix
  alert_emails            = var.alert_emails
  engagement_contact_arns = var.engagement_contact_arns
  applicable_regimes      = ["DPDPA", "CERTIN", "RBI_PARTNER", "CONTRACT"]
}
