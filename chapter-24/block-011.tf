variable "name_prefix" {
  type = string
}

variable "allowed_regions" {
  description = "Regions in which any non-global API call is permitted (India regions)."
  type        = list(string)
}

variable "baseline_target_ids" {
  description = "OU or account IDs that receive the baseline guardrails."
  type        = list(string)
}

variable "sandbox_target_ids" {
  description = "OU or account IDs that also receive the sandbox data-exfiltration guardrail."
  type        = list(string)
  default     = []
}

variable "exempt_principal_arn_patterns" {
  description = "Principals (security-admin, break-glass) exempt from selected denies."
  type        = list(string)
}
