variable "parent_id" {
  description = "Organization root ID or parent OU ID under which the programme OU is created."
  type        = string
}

variable "ou_name" {
  description = "Name of the programme organizational unit."
  type        = string
  default     = "PrivacyProgramme"
}

variable "evidence_account_name" {
  description = "Name of the evidence and reporting account."
  type        = string
  default     = "privacy-programme-evidence"
}

variable "evidence_account_email" {
  description = "Unique root e-mail address for the evidence account. Supply at plan time."
  type        = string
}

variable "security_hub_admin_account_id" {
  description = "Account ID to delegate as Security Hub administrator. Leave empty to skip."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Tags applied to the OU and account."
  type        = map(string)
  default     = {}
}
