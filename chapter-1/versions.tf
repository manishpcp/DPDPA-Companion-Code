terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }

  # Partial backend configuration: values are injected at `terraform init`
  # from environment variables, never committed.
  backend "s3" {}
}
