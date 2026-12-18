variable "aws_region" {
  description = "Primary AWS region for this stack."
  type        = string
  default     = "ap-south-1"

  validation {
    condition     = contains(var.allowed_regions, var.aws_region)
    error_message = "aws_region must be one of allowed_regions."
  }
}

variable "dr_region" {
  description = "Disaster-recovery region (documentation and tagging only in this chapter)."
  type        = string
  default     = "ap-south-2"
}

variable "allowed_regions" {
  description = "Regions permitted for personal-data workloads."
  type        = list(string)
  default     = ["ap-south-1", "ap-south-2"]
}

variable "allowed_account_ids" {
  description = "Optional guard: restrict the provider to these account IDs. Supply via TF_VAR_allowed_account_ids."
  type        = list(string)
  default     = []
}

variable "environment" {
  description = "Deployment environment."
  type        = string
  default     = "sandbox"

  validation {
    condition     = contains(["sandbox", "nonprod", "prod"], var.environment)
    error_message = "environment must be sandbox, nonprod or prod."
  }
}

variable "org_prefix" {
  description = "Short prefix for resource names."
  type        = string
  default     = "kk"
}

variable "owner_team" {
  description = "Owning team tag."
  type        = string
  default     = "privacy-engineering"
}

variable "data_classification" {
  description = "Default data classification tag."
  type        = string
  default     = "personal-data"
}
