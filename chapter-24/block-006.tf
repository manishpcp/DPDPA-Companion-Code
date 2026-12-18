# Default provider = management account (Organizations, SCPs, organization trail).
provider "aws" {
  region = var.primary_region

  default_tags {
    tags = var.default_tags
  }
}

# Log archive account: immutable log bucket and its KMS key.
provider "aws" {
  alias  = "log_archive"
  region = var.primary_region

  assume_role {
    role_arn = "arn:aws:iam::${var.log_archive_account_id}:role/${var.cross_account_role_name}"
  }

  default_tags {
    tags = var.default_tags
  }
}

# Security account: delegated administrator, evidence collector, dashboards.
provider "aws" {
  alias  = "security"
  region = var.primary_region

  assume_role {
    role_arn = "arn:aws:iam::${var.security_account_id}:role/${var.cross_account_role_name}"
  }

  default_tags {
    tags = var.default_tags
  }
}
