// ---- versions.tf ----
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

// ---- variables.tf ----
variable "aws_region" {
  description = "Region used for provider API calls (Organizations is a global service)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for policy and rule names."
  type        = string
  default     = "dpdpa-vendor"
}

variable "target_ids" {
  description = "Organization root, OU or account IDs to attach the SCPs to. Start with a sandbox OU."
  type        = list(string)

  validation {
    condition     = length(var.target_ids) > 0
    error_message = "Provide at least one target (OU, account or root) ID."
  }
}

variable "approved_regions" {
  description = "Regions in which workloads and data may live (primary and DR)."
  type        = list(string)
  default     = ["ap-south-1", "ap-south-2"]
}

variable "exempt_principal_arns" {
  description = "Break-glass or platform role ARN patterns exempt from the deny statements."
  type        = list(string)

  validation {
    condition     = length(var.exempt_principal_arns) > 0
    error_message = "Provide at least one break-glass principal pattern so you cannot lock yourself out."
  }
}

variable "global_service_actions" {
  description = "Actions with global or us-east-1-homed endpoints that must not be blocked by the region guard. Derive from AWS's published region-deny example and test in a sandbox."
  type        = list(string)
  default = [
    "account:*", "artifact:*", "bcm-data-exports:*", "budgets:*", "ce:*", "cloudfront:*",
    "cur:*", "globalaccelerator:*", "health:*", "iam:*", "organizations:*", "pricing:*",
    "route53:*", "route53domains:*", "s3:ListAllMyBuckets", "shield:*", "sts:*",
    "support:*", "trustedadvisor:*", "waf:*", "wafv2:*"
  ]
}

variable "denied_service_actions" {
  description = "Action prefixes for services that are not on your approved-services register. Illustrative defaults."
  type        = list(string)
  default     = ["lightsail:*", "gamelift:*", "groundstation:*", "braket:*"]
}

variable "enable_access_analyzer" {
  description = "Create an organization-level IAM Access Analyzer (run from the management or delegated-admin account)."
  type        = bool
  default     = true
}

variable "enable_secret_rotation_rule" {
  description = "Create an AWS Config rule flagging secrets without rotation. Requires AWS Config to be recording."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Tags applied to supported resources."
  type        = map(string)
  default     = { programme = "dpdpa", chapter = "vendor-supply-chain" }
}

// ---- main.tf ----
provider "aws" {
  region = var.aws_region
}

locals {
  region_guard_document = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyOutsideApprovedRegions"
        Effect    = "Deny"
        NotAction = var.global_service_actions
        Resource  = "*"
        Condition = {
          StringNotEquals = { "aws:RequestedRegion" = var.approved_regions }
          ArnNotLike      = { "aws:PrincipalARN" = var.exempt_principal_arns }
        }
      }
    ]
  }

  service_guard_document = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "DenyUnapprovedServices"
        Effect   = "Deny"
        Action   = var.denied_service_actions
        Resource = "*"
        Condition = {
          ArnNotLike = { "aws:PrincipalARN" = var.exempt_principal_arns }
        }
      }
    ]
  }

  service_guard_enabled = length(var.denied_service_actions) > 0
}

# SCPs are limited to 5,120 characters per policy; keep the exemption lists short.
resource "aws_organizations_policy" "region_guard" {
  name        = "${var.name_prefix}-region-guard"
  description = "Deny API calls outside approved Indian regions (data residency control for processors and own workloads)."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(local.region_guard_document)
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "region_guard" {
  for_each  = toset(var.target_ids)
  policy_id = aws_organizations_policy.region_guard.id
  target_id = each.value
}

resource "aws_organizations_policy" "service_guard" {
  count       = local.service_guard_enabled ? 1 : 0
  name        = "${var.name_prefix}-service-guard"
  description = "Deny services that have not passed vendor due diligence."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(local.service_guard_document)
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "service_guard" {
  for_each  = local.service_guard_enabled ? toset(var.target_ids) : toset([])
  policy_id = aws_organizations_policy.service_guard[0].id
  target_id = each.value
}

resource "aws_accessanalyzer_analyzer" "external_access" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "${var.name_prefix}-external-access"
  type          = "ORGANIZATION"
  tags          = var.tags
}

resource "aws_config_config_rule" "secret_rotation" {
  count = var.enable_secret_rotation_rule ? 1 : 0
  name  = "${var.name_prefix}-secret-rotation-enabled"

  source {
    owner             = "AWS"
    source_identifier = "SECRETSMANAGER_ROTATION_ENABLED_CHECK"
  }

  tags = var.tags
}

// ---- outputs.tf ----
output "region_guard_policy_id" {
  description = "ID of the region-restriction SCP."
  value       = aws_organizations_policy.region_guard.id
}

output "service_guard_policy_id" {
  description = "ID of the service-restriction SCP, if created."
  value       = try(aws_organizations_policy.service_guard[0].id, null)
}

output "access_analyzer_arn" {
  description = "ARN of the organization analyzer, if created."
  value       = try(aws_accessanalyzer_analyzer.external_access[0].arn, null)
}
