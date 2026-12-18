variable "name_prefix" {
  description = "Prefix applied to policy and rule names."
  type        = string
  default     = "dpdpa"
}

variable "create_org_policies" {
  description = "Create the tag policy and SCP. Run this in the Organizations management account."
  type        = bool
  default     = true
}

variable "create_config_rule" {
  description = "Create the AWS Config REQUIRED_TAGS rule. Run this in each workload account. A configuration recorder must already exist."
  type        = bool
  default     = false
}

variable "policy_target_id" {
  description = "Organization root ID, OU ID or account ID to attach policies to. Supplied by the caller."
  type        = string
  default     = ""
}

variable "allowed_roles" {
  description = "Allowed values for the dp_role tag."
  type        = list(string)
  default     = ["fiduciary", "joint_fiduciary", "processor", "not_in_scope"]
}

variable "allowed_data_classes" {
  description = "Allowed values for the dp_data_class tag."
  type        = list(string)
  default = [
    "personal_basic",
    "personal_financial",
    "personal_location",
    "personal_children",
    "personal_credentials",
    "pseudonymised",
    "non_personal",
  ]
}

variable "allowed_principals" {
  description = "Allowed values for the dp_principal tag."
  type        = list(string)
  default     = ["customer", "rider", "employee", "merchant_contact", "none"]
}

variable "enforced_resource_types" {
  description = "Resource types for tag policy enforcement. Leave empty for report-only mode. Check the AWS documentation for supported types."
  type        = list(string)
  default     = []
}

variable "enable_scp" {
  description = "Create and attach an SCP that denies creation of selected resources without a dp_role request tag."
  type        = bool
  default     = false
}

variable "breakglass_role_name" {
  description = "Name (not ARN) of a role exempt from the SCP. Matched across accounts with a wildcard account ID."
  type        = string
  default     = "dp-breakglass"
}

variable "config_resource_types" {
  description = "Config resource types covered by the REQUIRED_TAGS rule."
  type        = list(string)
  default = [
    "AWS::EC2::Instance",
    "AWS::RDS::DBInstance",
    "AWS::S3::Bucket",
    "AWS::DynamoDB::Table",
  ]
}

variable "required_tag_keys" {
  description = "Up to six tag keys checked by the Config rule."
  type        = list(string)
  default     = ["dp_role", "dp_purpose", "dp_data_class", "dp_owner"]

  validation {
    condition     = length(var.required_tag_keys) >= 1 && length(var.required_tag_keys) <= 6
    error_message = "required_tag_keys must contain between 1 and 6 keys."
  }
}
