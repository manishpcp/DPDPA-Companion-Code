variable "aws_region" {
  description = "Primary region (for example ap-south-1 Mumbai or ap-south-2 Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names, for example kiranakart-prod."
  type        = string
}

variable "enable_org_services" {
  description = "Create organisation trail, GuardDuty, Security Hub and SCP resources. Set false when only creating data keys."
  type        = bool
  default     = true
}

variable "security_account_id" {
  description = "Account ID of the delegated security tooling account (GuardDuty and Security Hub administrator). Supply from your environment."
  type        = string
  default     = ""
}

variable "log_retention_days" {
  description = "Days to retain organisation trail logs. Rule 6(1)(e) points to at least one year; confirm with counsel and any longer sector requirement."
  type        = number
  default     = 400

  validation {
    condition     = var.log_retention_days >= 365
    error_message = "log_retention_days must be at least 365."
  }
}

variable "guardrail_target_ids" {
  description = "Organisation root, OU or account IDs to attach the guardrail SCP to. Empty means the policy is created but not attached."
  type        = list(string)
  default     = []
}

variable "break_glass_role_arns" {
  description = "Role ARN patterns exempt from tamper-protection SCP statements."
  type        = list(string)
  default     = []
}

variable "deny_new_access_keys" {
  description = "Add an SCP statement that blocks creation of new IAM access keys."
  type        = bool
  default     = false
}

variable "data_key_names" {
  description = "Customer-managed KMS keys to create in the default provider's account."
  type        = list(string)
  default     = ["pii-data", "backup", "secrets"]
}

variable "data_key_user_role_arns" {
  description = "Role ARNs allowed to use the data keys (encrypt, decrypt, data key generation)."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default     = {}
}
