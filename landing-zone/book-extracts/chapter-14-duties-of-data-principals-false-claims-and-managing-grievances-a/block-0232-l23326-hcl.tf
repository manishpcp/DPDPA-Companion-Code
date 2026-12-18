// ---- versions.tf ----
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }
}

// ---- variables.tf ----
variable "aws_region" {
  description = "Region for the provider and for regional WAF resources (CloudFront-scope ACLs must be created in us-east-1 with a provider alias)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "rights-portal"
}

variable "scope" {
  description = "WAF scope: REGIONAL (ALB, API Gateway, Cognito) or CLOUDFRONT."
  type        = string
  default     = "REGIONAL"

  validation {
    condition     = contains(["REGIONAL", "CLOUDFRONT"], var.scope)
    error_message = "scope must be REGIONAL or CLOUDFRONT."
  }
}

variable "associate_resource_arn" {
  description = "ARN of the ALB or API Gateway stage to protect. Leave empty to create the ACL without association."
  type        = string
  default     = ""
}

variable "rights_path_prefix" {
  description = "URI prefix of the rights portal, for example /rights."
  type        = string
  default     = "/rights"
}

variable "erasure_path_prefix" {
  description = "URI prefix of the erasure endpoint, which is rate-limited more tightly."
  type        = string
  default     = "/rights/erasure"
}

variable "otp_path_prefix" {
  description = "URI prefix of the OTP send endpoint (protects against SMS pumping and enumeration)."
  type        = string
  default     = "/auth/otp"
}

variable "portal_rate_limit" {
  description = "Max requests per evaluation window per client for the whole rights portal."
  type        = number
  default     = 300
}

variable "erasure_rate_limit" {
  description = "Max requests per evaluation window per client for the erasure endpoint."
  type        = number
  default     = 20
}

variable "otp_rate_limit" {
  description = "Max requests per evaluation window per client for the OTP endpoint."
  type        = number
  default     = 15
}

variable "evaluation_window_sec" {
  description = "Rate-limit evaluation window. WAF supports 60, 120, 300 or 600 seconds."
  type        = number
  default     = 300
}

variable "rate_limit_action" {
  description = "Action when a rate limit trips: captcha, challenge or block. Prefer captcha or challenge so genuine people can still proceed."
  type        = string
  default     = "captcha"

  validation {
    condition     = contains(["captcha", "challenge", "block"], var.rate_limit_action)
    error_message = "rate_limit_action must be captcha, challenge or block."
  }
}

variable "monitor_only" {
  description = "When true, every rule counts instead of enforcing. Start true, review logs, then set false."
  type        = bool
  default     = true
}

variable "use_forwarded_ip" {
  description = "Aggregate by the X-Forwarded-For client IP (needed behind CloudFront or another proxy)."
  type        = bool
  default     = false
}

variable "enable_bot_control" {
  description = "Add the AWS Managed Bot Control rule group (additional AWS charges apply)."
  type        = bool
  default     = true
}

variable "bot_control_inspection_level" {
  description = "COMMON or TARGETED."
  type        = string
  default     = "COMMON"
}

variable "log_retention_days" {
  description = "Retention for WAF logs. Logs include IP addresses; keep the minimum your security and Rule 6 duties need."
  type        = number
  default     = 365
}

variable "log_kms_key_arn" {
  description = "Optional KMS key ARN for the log group."
  type        = string
  default     = null
}

variable "alarm_actions" {
  description = "SNS topic ARNs notified when blocked or counted requests spike."
  type        = list(string)
  default     = []
}

variable "alarm_threshold" {
  description = "Requests tripping any rule in five minutes that raises the alarm."
  type        = number
  default     = 500
}

variable "tags" {
  description = "Tags for supported resources."
  type        = map(string)
  default     = { programme = "dpdpa", chapter = "grievances-and-rights-portal" }
}

// ---- main.tf ----
provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

locals {
  aggregate_key  = var.use_forwarded_ip ? "FORWARDED_IP" : "IP"
  rate_action    = var.monitor_only ? "count" : var.rate_limit_action
  managed_action = var.monitor_only ? "count" : "none"

  rate_rules = [
    { name = "otp-send-limit", priority = 10, limit = var.otp_rate_limit, prefix = var.otp_path_prefix },
    { name = "erasure-limit", priority = 20, limit = var.erasure_rate_limit, prefix = var.erasure_path_prefix },
    { name = "portal-limit", priority = 30, limit = var.portal_rate_limit, prefix = var.rights_path_prefix },
  ]

  managed_groups = concat(
    [
      { name = "AWSManagedRulesAmazonIpReputationList", priority = 40 },
      { name = "AWSManagedRulesCommonRuleSet", priority = 50 },
    ],
    var.enable_bot_control ? [{ name = "AWSManagedRulesBotControlRuleSet", priority = 60 }] : []
  )
}

resource "aws_wafv2_web_acl" "rights_portal" {
  name        = "${var.name_prefix}-acl"
  description = "Rate limits and bot controls for the Data Principal rights portal."
  scope       = var.scope

  default_action {
    allow {}
  }

  dynamic "rule" {
    for_each = local.rate_rules
    content {
      name     = rule.value.name
      priority = rule.value.priority

      dynamic "action" {
        for_each = [local.rate_action]
        content {
          dynamic "count" {
            for_each = action.value == "count" ? [1] : []
            content {}
          }
          dynamic "captcha" {
            for_each = action.value == "captcha" ? [1] : []
            content {}
          }
          dynamic "challenge" {
            for_each = action.value == "challenge" ? [1] : []
            content {}
          }
          dynamic "block" {
            for_each = action.value == "block" ? [1] : []
            content {}
          }
        }
      }

      statement {
        rate_based_statement {
          limit                 = rule.value.limit
          aggregate_key_type    = local.aggregate_key
          evaluation_window_sec = var.evaluation_window_sec

          dynamic "forwarded_ip_config" {
            for_each = var.use_forwarded_ip ? [1] : []
            content {
              header_name       = "X-Forwarded-For"
              fallback_behavior = "MATCH"
            }
          }

          scope_down_statement {
            byte_match_statement {
              search_string         = rule.value.prefix
              positional_constraint = "STARTS_WITH"

              field_to_match {
                uri_path {}
              }

              text_transformation {
                priority = 0
                type     = "NONE"
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        sampled_requests_enabled   = true
        metric_name                = "${var.name_prefix}-${rule.value.name}"
      }
    }
  }

  dynamic "rule" {
    for_each = local.managed_groups
    content {
      name     = rule.value.name
      priority = rule.value.priority

      override_action {
        dynamic "count" {
          for_each = local.managed_action == "count" ? [1] : []
          content {}
        }
        dynamic "none" {
          for_each = local.managed_action == "none" ? [1] : []
          content {}
        }
      }

      statement {
        managed_rule_group_statement {
          name        = rule.value.name
          vendor_name = "AWS"

          dynamic "managed_rule_group_configs" {
            for_each = rule.value.name == "AWSManagedRulesBotControlRuleSet" ? [1] : []
            content {
              aws_managed_rules_bot_control_rule_set {
                inspection_level = var.bot_control_inspection_level
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        sampled_requests_enabled   = true
        metric_name                = "${var.name_prefix}-${rule.value.name}"
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    sampled_requests_enabled   = true
    metric_name                = "${var.name_prefix}-acl"
  }

  tags = var.tags
}

resource "aws_wafv2_web_acl_association" "rights_portal" {
  count        = var.associate_resource_arn == "" ? 0 : 1
  resource_arn = var.associate_resource_arn
  web_acl_arn  = aws_wafv2_web_acl.rights_portal.arn
}

# WAF log group names must start with "aws-waf-logs-".
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.name_prefix}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.log_kms_key_arn
  tags              = var.tags
}

data "aws_iam_policy_document" "waf_logs" {
  statement {
    sid       = "AllowWafLogDelivery"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.waf.arn}:*"]

    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "waf" {
  policy_name     = "${var.name_prefix}-waf-log-delivery"
  policy_document = data.aws_iam_policy_document.waf_logs.json
}

resource "aws_wafv2_web_acl_logging_configuration" "rights_portal" {
  resource_arn            = aws_wafv2_web_acl.rights_portal.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]

  # Keep credentials and cookies out of the logs.
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }

  redacted_fields {
    single_header {
      name = "cookie"
    }
  }

  # Data minimisation: log only requests that a rule acted on.
  logging_filter {
    default_behavior = "DROP"

    filter {
      behavior    = "KEEP"
      requirement = "MEETS_ANY"

      condition {
        action_condition {
          action = "BLOCK"
        }
      }

      condition {
        action_condition {
          action = "COUNT"
        }
      }

      condition {
        action_condition {
          action = "CAPTCHA"
        }
      }

      condition {
        action_condition {
          action = "CHALLENGE"
        }
      }
    }
  }

  depends_on = [aws_cloudwatch_log_resource_policy.waf]
}

resource "aws_cloudwatch_metric_alarm" "attack_surge" {
  alarm_name          = "${var.name_prefix}-rule-trips"
  alarm_description   = "Unusual number of requests tripping rights-portal WAF rules; check the abuse-review queue (Chapter 14)."
  namespace           = "AWS/WAFV2"
  metric_name         = "CountedRequests"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.alarm_threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_actions

  dimensions = {
    WebACL = aws_wafv2_web_acl.rights_portal.name
    Rule   = "ALL"
    Region = var.scope == "REGIONAL" ? var.aws_region : "Global"
  }

  tags = var.tags
}

// ---- outputs.tf ----
output "web_acl_arn" {
  description = "ARN of the rights-portal web ACL."
  value       = aws_wafv2_web_acl.rights_portal.arn
}

output "log_group_name" {
  description = "WAF log group (starts with aws-waf-logs-)."
  value       = aws_cloudwatch_log_group.waf.name
}
