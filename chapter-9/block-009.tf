variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "management_role_arn" {
  type = string
}

variable "security_role_arn" {
  type = string
}

variable "security_account_id" {
  type = string
}

variable "guardrail_target_ids" {
  type    = list(string)
  default = []
}

provider "aws" {
  region = var.aws_region
}

provider "aws" {
  alias  = "management"
  region = var.aws_region
  assume_role {
    role_arn = var.management_role_arn   # supplied from your pipeline environment
  }
}

provider "aws" {
  alias  = "security"
  region = var.aws_region
  assume_role {
    role_arn = var.security_role_arn     # supplied from your pipeline environment
  }
}

module "security_baseline" {
  source = "./security-baseline"

  providers = {
    aws            = aws
    aws.management = aws.management
    aws.security   = aws.security
  }

  name_prefix         = "kiranakart-prod"
  aws_region          = var.aws_region
  security_account_id = var.security_account_id
  guardrail_target_ids = var.guardrail_target_ids
}
