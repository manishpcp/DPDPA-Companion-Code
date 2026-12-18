terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }
}

variable "aws_region" {
  description = "Region for Config and Security Hub (use an Indian Region for Indian workloads)."
  type        = string
  default     = "ap-south-1"
}

variable "name_prefix" {
  description = "Prefix for conformance pack and rule names."
  type        = string
  default     = "ucl"
}

variable "log_retention_days" {
  description = "Minimum CloudWatch log retention in days (CERT-In expects 180 within Indian jurisdiction)."
  type        = number
  default     = 180
}

variable "enable_securityhub_account" {
  description = "Set false if Security Hub is already enabled by the programme rails or an organisation policy."
  type        = bool
  default     = true
}

variable "securityhub_standard_suffixes" {
  description = "Regional standards to subscribe to, as 'standards/<name>/v/<version>' (verify the current list)."
  type        = list(string)
  default     = ["standards/aws-foundational-security-best-practices/v/1.0.0"]
}

variable "packs" {
  description = "Conformance packs keyed by short name. Rule keys must be alphanumeric (used as template resource IDs)."
  type = map(object({
    rules = map(object({
      identifier = string
      parameters = optional(map(string), {})
    }))
  }))
  default = {
    logging-certin = {
      rules = {
        CloudTrailEnabled     = { identifier = "CLOUD_TRAIL_ENABLED" }
        CloudTrailValidation  = { identifier = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED" }
        CloudTrailS3DataEvent = { identifier = "CLOUDTRAIL_S3_DATAEVENTS_ENABLED" }
        LogGroupRetention     = { identifier = "CW_LOGGROUP_RETENTION_PERIOD_CHECK" }
        LogGroupEncrypted     = { identifier = "CLOUDWATCH_LOG_GROUP_ENCRYPTED" }
        VpcFlowLogs           = { identifier = "VPC_FLOW_LOGS_ENABLED" }
      }
    }
    data-protection = {
      rules = {
        S3SslOnly            = { identifier = "S3_BUCKET_SSL_REQUESTS_ONLY" }
        S3PublicAccessBlock  = { identifier = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED" }
        S3KmsDefaultEncrypt  = { identifier = "S3_DEFAULT_ENCRYPTION_KMS" }
        RdsStorageEncrypted  = { identifier = "RDS_STORAGE_ENCRYPTED" }
        EbsEncrypted         = { identifier = "ENCRYPTED_VOLUMES" }
        KmsKeyNotPendingDrop = { identifier = "KMS_CMK_NOT_SCHEDULED_FOR_DELETION" }
      }
    }
    identity-detection = {
      rules = {
        RootMfa           = { identifier = "ROOT_ACCOUNT_MFA_ENABLED" }
        GuardDutyEnabled  = { identifier = "GUARDDUTY_ENABLED_CENTRALIZED" }
      }
    }
  }

  validation {
    condition = alltrue([
      for p in values(var.packs) : alltrue([
        for k in keys(p.rules) : can(regex("^[A-Za-z0-9]+$", k))
      ])
    ])
    error_message = "Rule keys must be alphanumeric because they become CloudFormation-style resource IDs."
  }
}

provider "aws" {
  region = var.aws_region
}

locals {
  # The retention parameter is injected into the one rule that needs it, so that
  # the value lives in a single variable.
  rule_parameters = {
    CW_LOGGROUP_RETENTION_PERIOD_CHECK = { MinRetentionTime = tostring(var.log_retention_days) }
  }

  pack_templates = {
    for pack_name, pack in var.packs : pack_name => {
      Resources = {
        for rule_key, rule in pack.rules : rule_key => {
          Type = "AWS::Config::ConfigRule"
          Properties = merge(
            {
              ConfigRuleName = "${var.name_prefix}-${pack_name}-${rule_key}"
              Source = {
                Owner            = "AWS"
                SourceIdentifier = rule.identifier
              }
            },
            length(merge(try(local.rule_parameters[rule.identifier], {}), rule.parameters)) > 0 ? {
              InputParameters = merge(try(local.rule_parameters[rule.identifier], {}), rule.parameters)
            } : {}
          )
        }
      }
    }
  }
}

resource "aws_config_conformance_pack" "this" {
  for_each      = var.packs
  name          = "${var.name_prefix}-${each.key}"
  template_body = jsonencode(local.pack_templates[each.key])
}

resource "aws_securityhub_account" "this" {
  count = var.enable_securityhub_account ? 1 : 0
}

resource "aws_securityhub_standards_subscription" "this" {
  for_each      = toset(var.securityhub_standard_suffixes)
  standards_arn = "arn:aws:securityhub:${var.aws_region}::${each.value}"
  depends_on    = [aws_securityhub_account.this]
}

output "conformance_pack_names" {
  value = [for p in aws_config_conformance_pack.this : p.name]
}
