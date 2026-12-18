variable "name_prefix" {
  type = string
}

variable "logs_bucket_name" {
  description = "Central log archive bucket receiving AWS Config snapshots and history."
  type        = string
}

variable "required_tag_keys" {
  description = "Mandatory tag keys (Chapter 2 tagging standard), at most 6."
  type        = list(string)
}

variable "min_log_retention" {
  description = "Minimum CloudWatch Logs retention (days) enforced by an AWS Config rule."
  type        = number
  default     = 365
}

variable "enable_guardduty" {
  type    = bool
  default = true
}

variable "enable_macie" {
  description = "Confirm Macie availability in your chosen India regions before enabling."
  type        = bool
  default     = true
}

variable "enable_securityhub" {
  type    = bool
  default = true
}

variable "ebs_default_kms_key_arn" {
  description = "Optional customer-managed key for default EBS encryption. Empty uses the AWS-managed key."
  type        = string
  default     = ""
}
