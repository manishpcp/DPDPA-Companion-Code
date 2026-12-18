variable "aws_region" {
  type    = string
  default = "ap-south-1" # or ap-south-2 (Hyderabad)
}

variable "quicksight_principal_arn" {
  type    = string
  default = ""
}

provider "aws" {
  region = var.aws_region
}

provider "aws" {
  alias  = "cur"
  region = "us-east-1"
}

module "penalty_reporting" {
  source = "../modules/penalty-reporting"

  providers = {
    aws     = aws
    aws.cur = aws.cur
  }

  bucket_region            = var.aws_region
  enable_quicksight        = var.quicksight_principal_arn != ""
  quicksight_principal_arn = var.quicksight_principal_arn
}

output "heatmap_upload_location" {
  value = module.penalty_reporting.heatmap_upload_location
}
