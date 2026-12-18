provider "aws" {
  region = var.aws_region
}

module "parental_consent" {
  source                = "./modules/parental-consent"
  aws_region            = var.aws_region
  name_prefix           = var.name_prefix
  ses_from_domain       = var.ses_from_domain
  hmac_secret_arn       = var.hmac_secret_arn
  verification_base_url = var.verification_base_url
}
