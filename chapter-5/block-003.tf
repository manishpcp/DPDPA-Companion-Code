variable "aws_region" {
  description = "Region where Macie runs (must match the provider), e.g. ap-south-1 or ap-south-2."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for named resources."
  type        = string
  default     = "dpdpa"
}

variable "results_bucket_name" {
  description = "Globally unique name for the Macie classification results bucket."
  type        = string
}

variable "target_bucket_names" {
  description = "S3 buckets (in this account) to include in the classification job."
  type        = list(string)
}

variable "manage_macie_account" {
  description = "Set false if Macie is already enabled and managed elsewhere."
  type        = bool
  default     = true
}

variable "finding_publishing_frequency" {
  description = "How often Macie publishes updated findings to Security Hub / EventBridge."
  type        = string
  default     = "FIFTEEN_MINUTES"
}

variable "job_type" {
  description = "ONE_TIME or SCHEDULED."
  type        = string
  default     = "SCHEDULED"

  validation {
    condition     = contains(["ONE_TIME", "SCHEDULED"], var.job_type)
    error_message = "job_type must be ONE_TIME or SCHEDULED."
  }
}

variable "weekly_schedule_day" {
  description = "Day of week for SCHEDULED jobs (MONDAY ... SUNDAY)."
  type        = string
  default     = "MONDAY"
}

variable "sampling_percentage" {
  description = "Percentage of eligible objects to analyse (1-100)."
  type        = number
  default     = 100

  validation {
    condition     = var.sampling_percentage >= 1 && var.sampling_percentage <= 100
    error_message = "sampling_percentage must be between 1 and 100."
  }
}

variable "results_retention_days" {
  description = "Days to keep exported classification results before expiry."
  type        = number
  default     = 365
}

variable "notification_topic_arn" {
  description = "Optional SNS topic ARN to receive Macie classification findings via EventBridge. The topic policy must allow events.amazonaws.com to publish. Leave empty to skip."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Additional tags for all resources."
  type        = map(string)
  default     = {}
}
