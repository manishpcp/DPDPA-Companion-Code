variable "aws_region" {
  description = "Region for the vault (for example ap-south-1 Mumbai or ap-south-2 Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix used to name vault resources."
  type        = string
  default     = "dpdpa-evidence"
}

variable "bucket_suffix" {
  description = "Unique suffix to make the bucket name globally unique (for example your org short name)."
  type        = string
}

variable "object_lock_mode" {
  description = "COMPLIANCE for production (cannot be shortened by anyone); GOVERNANCE for non-production."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["COMPLIANCE", "GOVERNANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be COMPLIANCE or GOVERNANCE."
  }
}

variable "retention_days" {
  description = "Default Object Lock retention in days. Agree with Legal before using COMPLIANCE."
  type        = number
  default     = 2557
}

variable "archive_after_days" {
  description = "Days before transitioning evidence to Glacier Instant Retrieval."
  type        = number
  default     = 180
}

variable "cloudtrail_retention_days" {
  description = "Retention for CloudTrail Lake event data stores."
  type        = number
  default     = 2557
}

variable "kms_deletion_window_days" {
  type    = number
  default = 30
}

variable "tags" {
  type = map(string)
  default = {
    Purpose = "dpdpa-inquiry-evidence"
  }
}
