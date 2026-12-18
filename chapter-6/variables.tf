variable "aws_region" {
  description = "Region for the consent ledger (for example ap-south-1 Mumbai or ap-south-2 Hyderabad)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names, for example kiranakart-prod."
  type        = string
}

variable "cognito_user_pool_id" {
  description = "Cognito user pool ID used by the JWT authorizer."
  type        = string
}

variable "cognito_app_client_id" {
  description = "Cognito app client ID accepted as the token audience."
  type        = string
}

variable "purpose_ids" {
  description = "Allowed purpose identifiers from the purpose register."
  type        = list(string)
  default = [
    "acct_fulfilment",
    "payments_fraud",
    "mkt_whatsapp",
    "mkt_sms",
    "mkt_email",
    "mkt_push",
    "personalisation",
    "analytics_sdk",
  ]
}

variable "privacy_ops_group" {
  description = "Cognito group whose members may read or write consent events for any subject."
  type        = string
  default     = "privacy-ops"
}

variable "event_source" {
  description = "EventBridge source string for consent events."
  type        = string
  default     = "consent.ledger"
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days. Align with your retention schedule (Chapter 9)."
  type        = number
  default     = 365
}

variable "kms_deletion_window_days" {
  description = "Waiting period before a scheduled KMS key deletion."
  type        = number
  default     = 30
}

variable "alarm_actions" {
  description = "SNS topic ARNs to notify when alarms fire. Supply from your environment."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Tags applied to all resources."
  type        = map(string)
  default     = {}
}
