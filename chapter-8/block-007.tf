variable "primary_region" {
  type    = string
  default = "ap-south-1"
}

variable "dr_region" {
  type    = string
  default = "ap-south-2"
}

variable "support_exports_bucket" {
  type = string
}

variable "erasure_admin_role_arn" {
  type = string
}

provider "aws" {
  region = var.primary_region
}

provider "aws" {
  alias  = "dr"
  region = var.dr_region
}

module "retention_dr" {
  source      = "./modules/dpdpa-retention-controls"
  providers   = { aws = aws.dr }
  aws_region  = var.dr_region
  name_prefix = "dpdpa-dr"
  create_plan = false
}

module "retention_primary" {
  source                 = "./modules/dpdpa-retention-controls"
  aws_region             = var.primary_region
  dr_vault_arn           = module.retention_dr.backup_vault_arn
  erasure_admin_role_arn = var.erasure_admin_role_arn
  crypto_shred_cohorts   = ["signup-2026-01"]

  s3_lifecycle = {
    support = {
      bucket_name = var.support_exports_bucket
      rules = [
        {
          id                         = "support-exports-expiry"
          prefix                     = "support-exports/"
          expiration_days            = 395
          noncurrent_expiration_days = 30
        }
      ]
    }
  }

  dynamodb_ttl_tables = {
    carts = {
      hash_key      = "user_id"
      range_key     = "cart_id"
      ttl_attribute = "expires_at"
    }
  }
}
