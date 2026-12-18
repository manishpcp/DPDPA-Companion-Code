variable "register_file" {
  description = "Path to the YAML obligations register (the same file kk_register.py reads)."
  type        = string
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "kk"
}

variable "framework_name" {
  description = "Name of the Audit Manager custom framework."
  type        = string
  default     = "kk-dpdpa-register"
}

variable "framework_description" {
  description = "Description of the custom framework."
  type        = string
  default     = "Internal obligations register for the DPDP Act 2023 and DPDP Rules 2025. Not a legal determination."
}

variable "manage_registration" {
  description = "Register Audit Manager for this account and region. Set true only once per account and region."
  type        = bool
  default     = false
}

variable "deploy_conformance_pack" {
  description = "Create an AWS Config conformance pack from obligations that name a managed Config rule."
  type        = bool
  default     = true
}

variable "create_assessment" {
  description = "Create an Audit Manager assessment for the framework."
  type        = bool
  default     = false
}

variable "assessment_owner_role_arn" {
  description = "IAM role ARN for the assessment PROCESS_OWNER. Supply via TF_VAR_assessment_owner_role_arn."
  type        = string
  default     = ""
}

variable "reports_bucket_name" {
  description = "Existing S3 bucket for assessment reports. Supply via TF_VAR_reports_bucket_name."
  type        = string
  default     = ""
}

variable "account_ids" {
  description = "Account IDs in assessment scope. Empty means the current account."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Tags applied to supported resources."
  type        = map(string)
  default     = {}
}
