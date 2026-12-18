variable "name_prefix" {
  type = string
}

variable "allowed_regions" {
  description = "India regions the collector scans and treats as permitted."
  type        = list(string)
}

variable "alert_email" {
  type    = string
  default = ""
}

variable "management_audit_role_arn" {
  description = "Read-only role in the management account for CloudTrail evidence. Empty disables cross-account CloudTrail checks."
  type        = string
  default     = ""
}

variable "config_rule_name_prefix" {
  type    = string
  default = "dpdp-"
}

variable "log_bucket_name" {
  description = "Central log bucket whose Object Lock settings are evidenced."
  type        = string
}

variable "lock_mode" {
  type    = string
  default = "GOVERNANCE"
}

variable "lock_days" {
  type    = number
  default = 365
}

variable "evidence_retention_extra_days" {
  description = "Extra days added to lock_days for the evidence bucket (evidence outlives logs by policy choice)."
  type        = number
  default     = 365
}

variable "schedule_daily" {
  description = "UTC cron for the daily run (default 02:30 UTC = 08:00 IST)."
  type        = string
  default     = "cron(30 2 * * ? *)"
}

variable "schedule_monthly" {
  description = "UTC cron for the monthly attestation run (default 1st of month, 03:30 UTC)."
  type        = string
  default     = "cron(30 3 1 * ? *)"
}

variable "lake_event_data_store_id" {
  description = "Optional CloudTrail Lake event data store ID (existing customers only)."
  type        = string
  default     = ""
}
