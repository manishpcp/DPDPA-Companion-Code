variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "dpdp"
}

variable "primary_region" {
  description = "Primary India region (Mumbai)."
  type        = string
  default     = "ap-south-1"
}

variable "secondary_region" {
  description = "Secondary India region (Hyderabad) for DR and replication."
  type        = string
  default     = "ap-south-2"
}

variable "log_archive_account_id" {
  description = "12-digit AWS account ID of the log archive account."
  type        = string
}

variable "security_account_id" {
  description = "12-digit AWS account ID of the security (audit/tooling) account."
  type        = string
}

variable "cross_account_role_name" {
  description = "Role that Terraform assumes in member accounts."
  type        = string
  default     = "OrganizationAccountAccessRole"
}

variable "ou_ids" {
  description = "Organizational unit IDs keyed by security, data, workloads, sandbox (written by scripts/bootstrap.sh)."
  type        = map(string)
}

variable "exempt_principal_arn_patterns" {
  description = "Break-glass and security-admin role ARN patterns allowed to bypass specific SCP denies."
  type        = list(string)
  default     = ["arn:aws:iam::*:role/dpdp-security-admin", "arn:aws:iam::*:role/dpdp-breakglass"]
}

variable "required_tag_keys" {
  description = "Mandatory tag keys from the Chapter 2 tagging standard (max 6). Supply them in dev.tfvars and prod.tfvars."
  type        = list(string)
  default     = ["data-classification", "owner", "environment", "dpdp-purpose"]

  validation {
    condition     = length(var.required_tag_keys) <= 6
    error_message = "The AWS Config REQUIRED_TAGS rule supports at most 6 tag keys."
  }
}

variable "default_tags" {
  description = "Tags applied to every resource by the provider."
  type        = map(string)
  default = {
    "managed-by" = "terraform"
    "component"  = "dpdpa-landing-zone"
  }
}

variable "log_lock_days" {
  description = "Object Lock default retention for the log archive (policy choice; Rule 6 indicates at least one year of relevant logs)."
  type        = number
  default     = 365
}

variable "log_expire_days" {
  description = "Days after which log objects expire (must be >= log_lock_days)."
  type        = number
  default     = 455
}

variable "object_lock_mode" {
  description = "GOVERNANCE or COMPLIANCE. COMPLIANCE cannot be shortened or removed once set."
  type        = string
  default     = "GOVERNANCE"
}

variable "alert_email" {
  description = "Optional e-mail subscribed to compliance alerts."
  type        = string
  default     = ""
}

variable "enable_cloudtrail_lake" {
  description = "CloudTrail Lake is closed to new customers from 31 May 2026. Leave false unless your organisation already uses it."
  type        = bool
  default     = false
}
