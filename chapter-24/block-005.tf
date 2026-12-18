terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.60, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
  }

  # Partial configuration: scripts/bootstrap.sh writes backend.hcl.
  # Usage: terraform init -backend-config=backend.hcl
  backend "s3" {}
}
