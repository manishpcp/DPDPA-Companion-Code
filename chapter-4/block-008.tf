variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "dpdpa"
}

variable "evidence_bucket_name" {
  description = "Globally unique name for the evidence bucket. Supplied by the caller."
  type        = string
}

variable "object_lock_mode" {
  description = "Default Object Lock retention mode. COMPLIANCE cannot be shortened or removed by anyone."
  type        = string
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "retention_days" {
  description = "Default retention in days for evidence objects."
  type        = number
  default     = 365
}

variable "monthly_budget_amount" {
  description = "Monthly budget for programme tooling in this account, as a string."
  type        = string
  default     = "100"
}

variable "budget_unit" {
  description = "Budget currency unit supported by your billing setup. Verify in the Budgets console."
  type        = string
  default     = "USD"
}

variable "alert_emails" {
  description = "Addresses to notify when forecast spend passes 80% of budget. Empty list skips the budget."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Tags applied to resources."
  type        = map(string)
  default     = {}
}
