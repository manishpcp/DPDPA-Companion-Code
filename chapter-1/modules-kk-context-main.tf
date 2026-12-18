data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  name_prefix = "${var.org_prefix}-${var.environment}"

  common_tags = {
    Programme          = "dpdpa-compliance"
    Environment        = var.environment
    Owner              = var.owner_team
    DataClassification = var.data_classification
    PrimaryRegion      = var.aws_region
    DrRegion           = var.dr_region
    ManagedBy          = "terraform"
  }

  region_in_policy = contains(var.allowed_regions, data.aws_region.current.name)
}

# Non-fatal assertion: surfaces a warning in plan/apply output.
check "region_is_permitted" {
  assert {
    condition     = local.region_in_policy
    error_message = "Active region is not in allowed_regions. Review data-residency policy before deploying personal-data workloads."
  }
}
