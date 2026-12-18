variable "name_prefix" {
  type = string
}

variable "trail_name" {
  type = string
}

variable "log_bucket_name" {
  type = string
}

variable "log_kms_key_arn" {
  type = string
}

variable "security_account_id" {
  type = string
}

variable "collector_role_name" {
  description = "Name of the evidence collector role in the security account (used to build the trust ARN)."
  type        = string
}

variable "s3_data_events" {
  description = "Log S3 object-level (data) events for all buckets. Costly; scope down once the data map is mature."
  type        = bool
  default     = true
}

variable "log_group_retention_days" {
  type    = number
  default = 365
}

variable "enable_lake" {
  description = "Create an organization event data store. CloudTrail Lake is closed to new customers from 31 May 2026."
  type        = bool
  default     = false
}

variable "lake_retention_days" {
  type    = number
  default = 365
}
