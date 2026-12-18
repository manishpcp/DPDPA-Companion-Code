variable "name_prefix" {
  type = string
}

variable "organization_id" {
  description = "AWS Organizations ID (o-xxxx), used to scope service access to the bucket and key."
  type        = string
}

variable "management_account_id" {
  type = string
}

variable "trail_name" {
  type = string
}

variable "lock_days" {
  type    = number
  default = 365
}

variable "expire_days" {
  type    = number
  default = 455

  validation {
    condition     = var.expire_days >= 1
    error_message = "expire_days must be positive."
  }
}

variable "lock_mode" {
  type    = string
  default = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.lock_mode)
    error_message = "lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "security_account_id" {
  description = "Account whose evidence collector may read bucket configuration (read-only)."
  type        = string
}

variable "collector_role_name" {
  description = "Name of the collector role in the security account."
  type        = string
}
