variable "aws_region" {
  description = "Primary Region, e.g. ap-south-1 (Mumbai) or ap-south-2 (Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names, e.g. kk-prod."
  type        = string
}

variable "alert_emails" {
  description = "Email addresses subscribed to breach alerts (DPO, security lead, legal)."
  type        = list(string)
  default     = []
}

variable "engagement_contact_arns" {
  description = "Incident Manager contact or escalation plan ARNs to engage on a breach incident."
  type        = list(string)
  default     = []
}

variable "create_replication_set" {
  description = "Create the Incident Manager replication set (only one per account; set false if it exists)."
  type        = bool
  default     = true
}

variable "applicable_regimes" {
  description = "Regimes whose clocks are computed. Valid: DPDPA, CERTIN, RBI_PARTNER, GDPR, CONTRACT, INSURER."
  type        = list(string)
  default     = ["DPDPA", "CERTIN", "CONTRACT"]
}

variable "guardduty_min_severity" {
  description = "Minimum GuardDuty severity routed into triage."
  type        = number
  default     = 7
}

variable "evidence_object_lock_days" {
  description = "Default Object Lock retention (days, GOVERNANCE mode) for the evidence bucket. 0 disables Object Lock."
  type        = number
  default     = 365
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days. Must be a valid CloudWatch value (e.g. 365, 400, 545)."
  type        = number
  default     = 400
}

variable "clock_overrides_json" {
  description = "Optional JSON map of clock id to hours, e.g. {\"DPDPA_BOARD_INITIAL\":12}. Treat all periods as values to verify."
  type        = string
  default     = "{}"
}

variable "tags" {
  description = "Extra tags."
  type        = map(string)
  default     = {}
}
