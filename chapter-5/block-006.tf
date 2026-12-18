provider "aws" {
  region = var.aws_region
}

variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "results_bucket_name" {
  type = string
}

variable "target_bucket_names" {
  type = list(string)
}

module "dpdpa_discovery" {
  source              = "./modules/dpdpa-macie-discovery"
  aws_region          = var.aws_region
  results_bucket_name = var.results_bucket_name
  target_bucket_names = var.target_bucket_names
  job_type            = "SCHEDULED"
  tags                = { CostCentre = "privacy-office" }
}
