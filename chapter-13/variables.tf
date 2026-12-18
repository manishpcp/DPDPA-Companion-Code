variable "aws_region" {
  description = "Region, e.g. ap-south-1 (Mumbai) or ap-south-2 (Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names, e.g. kk-prod."
  type        = string
}

variable "ses_from_domain" {
  description = "SES-verified domain used for parent notices."
  type        = string
}

variable "notice_from_local_part" {
  description = "Local part of the sender address."
  type        = string
  default     = "no-reply"
}

variable "hmac_secret_arn" {
  description = "Secrets Manager secret (JSON with link_hmac_key and broker_hmac_key). Create out-of-band."
  type        = string
}

variable "verification_base_url" {
  description = "Origin of the parent verification web page, e.g. https://consent.example.in (no trailing slash)."
  type        = string
}

variable "consent_validity_days" {
  description = "Internal policy: days a parental consent stays ACTIVE before re-consent. Not a legal period."
  type        = number
  default     = 365
}

variable "pending_ttl_days" {
  description = "Days a pending request waits for the parent before expiring."
  type        = number
  default     = 7
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention (valid value, e.g. 365 or 400)."
  type        = number
  default     = 400
}

variable "tags" {
  description = "Extra tags."
  type        = map(string)
  default     = {}
}
