variable "name_prefix" {
  description = "Prefix for all resource names."
  type        = string
  default     = "dpdp"
}

variable "tags" {
  description = "Extra tags applied to every resource."
  type        = map(string)
  default     = {}
}

variable "alert_email" {
  description = "Optional e-mail endpoint for alerts. Leave empty to subscribe later."
  type        = string
  default     = ""
}

variable "warn_days" {
  description = "Days before expiry at which the daily check raises a warning."
  type        = number
  default     = 30
}

variable "max_validity_days" {
  description = "Internal policy cap on the validity of any single register entry."
  type        = number
  default     = 365
}

variable "scan_regions" {
  description = "Regions scanned for exemption tags. Empty list means the module's own region."
  type        = list(string)
  default     = []
}

variable "schedule_expression" {
  description = "EventBridge schedule for the daily check (default 08:00 IST = 02:30 UTC)."
  type        = string
  default     = "cron(30 2 * * ? *)"
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention. Must be a value CloudWatch accepts."
  type        = number
  default     = 365
}

variable "evidence_retention_days" {
  description = "Default S3 Object Lock retention (governance mode) for evidence objects."
  type        = number
  default     = 365
}

variable "enable_config_rule" {
  description = "Create the AWS Config required-tags rule. Requires an active Config recorder."
  type        = bool
  default     = true
}

variable "case_bucket_arn" {
  description = "Optional ARN of the case-evidence bucket. If set, an ABAC policy for investigators is created."
  type        = string
  default     = ""
}

variable "case_access_not_after" {
  description = "ISO 8601 UTC time after which the investigator policy stops allowing reads. Fails closed by default."
  type        = string
  default     = "1970-01-01T00:00:00Z"
}
