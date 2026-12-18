data "aws_organizations_organization" "this" {}

locals {
  allowed_regions = [var.primary_region, var.secondary_region]
  trail_name      = "${var.name_prefix}-org-trail"
  baseline_ous    = [var.ou_ids["security"], var.ou_ids["data"], var.ou_ids["workloads"], var.ou_ids["sandbox"]]
}

# 1. Preventive guardrails (management account).
module "scp_guardrails" {
  source = "./modules/scp-guardrails"

  name_prefix                   = var.name_prefix
  allowed_regions               = local.allowed_regions
  baseline_target_ids           = local.baseline_ous
  sandbox_target_ids            = [var.ou_ids["sandbox"]]
  exempt_principal_arn_patterns = var.exempt_principal_arn_patterns
}

# 2. Immutable, India-only log archive (log archive account).
module "log_archive" {
  source = "./modules/log-archive"

  providers = {
    aws = aws.log_archive
  }

  name_prefix           = var.name_prefix
  organization_id       = data.aws_organizations_organization.this.id
  management_account_id = data.aws_organizations_organization.this.master_account_id
  trail_name            = local.trail_name
  lock_days             = var.log_lock_days
  expire_days           = var.log_expire_days
  lock_mode             = var.object_lock_mode
  security_account_id   = var.security_account_id
  collector_role_name   = "${var.name_prefix}-evidence-collector"
}

# 3. Organization trail (management account) delivering to the archive.
module "org_trail" {
  source = "./modules/org-trail"

  name_prefix         = var.name_prefix
  trail_name          = local.trail_name
  log_bucket_name     = module.log_archive.bucket_name
  log_kms_key_arn     = module.log_archive.kms_key_arn
  security_account_id = var.security_account_id
  collector_role_name = "${var.name_prefix}-evidence-collector"
  enable_lake         = var.enable_cloudtrail_lake
}

# 4. Detective baseline in the security account (repeat per account via account vending).
module "security_baseline_security" {
  source = "./modules/security-baseline"

  providers = {
    aws = aws.security
  }

  name_prefix       = var.name_prefix
  logs_bucket_name  = module.log_archive.bucket_name
  required_tag_keys = var.required_tag_keys
  min_log_retention = var.log_lock_days
}

# 5. Evidence automation (security account).
module "evidence_collector" {
  source = "./modules/evidence-collector"

  providers = {
    aws = aws.security
  }

  name_prefix                = var.name_prefix
  allowed_regions            = local.allowed_regions
  alert_email                = var.alert_email
  management_audit_role_arn  = module.org_trail.audit_role_arn
  config_rule_name_prefix    = "${var.name_prefix}-"
  log_bucket_name            = module.log_archive.bucket_name
  lock_mode                  = var.object_lock_mode
  lock_days                  = var.log_lock_days
}
