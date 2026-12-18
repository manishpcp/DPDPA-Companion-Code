variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "name_prefix" {
  type    = string
  default = "dpdpa-ai"
}

variable "bucket_suffix" {
  description = "Globally unique suffix for the log bucket."
  type        = string
}

variable "vpc_id" {
  type = string
}

variable "subnet_ids" {
  type = list(string)
}

variable "app_cidr_blocks" {
  description = "CIDR blocks of workloads allowed to reach the Bedrock endpoint."
  type        = list(string)
}

variable "allowed_regions" {
  description = "Regions in which Bedrock invocation is allowed (include cross-Region destinations only after review)."
  type        = list(string)
  default     = ["ap-south-1", "ap-south-2"]
}

variable "log_text_bodies" {
  description = "Deliver prompt and response text to logs. Keep false in production; true only in a controlled evaluation account."
  type        = bool
  default     = false
}

variable "log_retention_days" {
  description = "Retention for invocation logs. Must be a value CloudWatch Logs accepts (for example 7, 14, 30, 60, 90)."
  type        = number
  default     = 30
}

variable "blocked_message" {
  type    = string
  default = "This request cannot be processed because it may contain restricted personal data or unsafe instructions."
}

variable "pii_anonymize" {
  description = "Built-in PII entity types to mask."
  type        = list(string)
  default     = ["NAME", "EMAIL", "PHONE", "ADDRESS", "IP_ADDRESS"]
}

variable "pii_block" {
  description = "Built-in PII entity types that cause the request or response to be blocked."
  type        = list(string)
  default     = ["CREDIT_DEBIT_CARD_NUMBER", "CREDIT_DEBIT_CARD_CVV", "PASSWORD", "AWS_ACCESS_KEY", "AWS_SECRET_KEY"]
}

variable "tags" {
  type    = map(string)
  default = { Purpose = "dpdpa-ai-privacy" }
}
