variable "aws_region" {
  description = "Region this module instance runs in (used for tagging), e.g. ap-south-1 or ap-south-2."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for named resources."
  type        = string
  default     = "dpdpa"
}

variable "s3_lifecycle" {
  description = <<-EOT
    Map of lifecycle configurations keyed by a label. Each entry targets one existing bucket and
    lists expiry rules by prefix. Only ONE lifecycle configuration may exist per bucket; do not
    manage the same bucket elsewhere. Set periods from the approved retention schedule.
  EOT
  type = map(object({
    bucket_name = string
    rules = list(object({
      id                         = string
      prefix                     = string
      expiration_days            = number
      noncurrent_expiration_days = optional(number)
      abort_multipart_days       = optional(number, 7)
    }))
  }))
  default = {}
}

variable "dynamodb_ttl_tables" {
  description = "New DynamoDB tables with TTL enabled. Keys are assumed to be strings. For existing tables use the CLI."
  type = map(object({
    hash_key      = string
    range_key     = optional(string)
    ttl_attribute = string
    pitr_enabled  = optional(bool, false)
  }))
  default = {}
}

variable "create_plan" {
  description = "Create the backup plan, selection and IAM role. Set false for a vault-only instance (for example the DR Region)."
  type        = bool
  default     = true
}

variable "backup_retention_days" {
  description = "Backup plan retention (R6 ceiling target). Example default only."
  type        = number
  default     = 35
}

variable "backup_vault_min_retention_days" {
  description = "Vault lock minimum retention."
  type        = number
  default     = 7
}

variable "backup_vault_max_retention_days" {
  description = "Vault lock maximum retention: nothing in this vault can be kept longer."
  type        = number
  default     = 90
}

variable "backup_vault_kms_key_arn" {
  description = "Optional customer managed key for the vault. Null uses the AWS Backup default key."
  type        = string
  default     = null
}

variable "backup_selection_tag_key" {
  description = "Resources with this tag key and value are backed up by the plan."
  type        = string
  default     = "backup_class"
}

variable "backup_selection_tag_value" {
  description = "Tag value that selects resources for the operational plan."
  type        = string
  default     = "operational"
}

variable "backup_schedule" {
  description = "Backup schedule in cron (UTC). Default is 02:00 IST."
  type        = string
  default     = "cron(30 20 * * ? *)"
}

variable "dr_vault_arn" {
  description = "Optional destination vault ARN for cross-Region copies. The destination vault needs its own lock and ceiling."
  type        = string
  default     = ""
}

variable "crypto_shred_cohorts" {
  description = "Cohort labels (for example signup-2026-01). One customer managed key is created per cohort."
  type        = set(string)
  default     = []
}

variable "erasure_admin_role_arn" {
  description = "IAM role ARN that alone may disable or schedule deletion of cohort keys. Required when cohorts are set."
  type        = string
  default     = ""
}

variable "kms_deletion_window_days" {
  description = "KMS waiting period before deletion (7-30)."
  type        = number
  default     = 30

  validation {
    condition     = var.kms_deletion_window_days >= 7 && var.kms_deletion_window_days <= 30
    error_message = "kms_deletion_window_days must be between 7 and 30."
  }
}

variable "tags" {
  description = "Additional tags for all resources."
  type        = map(string)
  default     = {}
}
