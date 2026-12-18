variable "aws_region" {
  description = "Region for buckets and AppConfig (for example ap-south-1 Mumbai or ap-south-2 Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names, for example kiranakart-prod."
  type        = string
}

variable "languages" {
  description = "Language codes served by the notice site (ISO 639-1 where available)."
  type        = list(string)
  default     = ["en", "hi", "ta"]
}

variable "default_language" {
  description = "Fallback language."
  type        = string
  default     = "en"
}

variable "domain_aliases" {
  description = "Custom domain names for the distribution. Leave empty to use the CloudFront domain."
  type        = list(string)
  default     = []
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN in us-east-1 for domain_aliases. Leave empty to use the default CloudFront certificate."
  type        = string
  default     = ""
}

variable "notice_lock_days" {
  description = "Governance-mode Object Lock retention for notice versions."
  type        = number
  default     = 365
}

variable "noncurrent_version_retention_days" {
  description = "Days to keep non-current notice versions before expiry. Align with your evidence retention schedule (Chapter 9)."
  type        = number
  default     = 2555
}

variable "evidence_lock_days" {
  description = "Governance-mode Object Lock retention for audit snapshots."
  type        = number
  default     = 365
}

variable "initial_notice_flags" {
  description = "Initial AppConfig content mapping purposes and languages to notice versions."
  type        = any
  default = {
    schema = "1"
    notices = {
      acct_fulfilment = { en = "2026-12-01.en.v1", hi = "2026-12-01.hi.v1", ta = "2026-12-01.ta.v1" }
      mkt_whatsapp    = { en = "2026-12-01.en.v1", hi = "2026-12-01.hi.v1", ta = "2026-12-01.ta.v1" }
    }
  }
}

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default     = {}
}
