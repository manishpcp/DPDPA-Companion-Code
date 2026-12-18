module "context" {
  source = "./modules/kk-context"

  aws_region          = var.aws_region
  dr_region           = var.dr_region
  allowed_regions     = var.allowed_regions
  environment         = var.environment
  org_prefix          = var.org_prefix
  owner_team          = var.owner_team
  data_classification = var.data_classification
}
