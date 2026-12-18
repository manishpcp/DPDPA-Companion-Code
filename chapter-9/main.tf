locals {
  org = var.enable_org_services ? 1 : 0

  common_tags = merge(var.tags, {
    Module  = "security-baseline"
    Purpose = "dpdpa-rule6-safeguards"
  })

  trail_name = "${var.name_prefix}-org-trail"

  standards = {
    fsbp = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
    cis5 = "arn:aws:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/5.0.0"
  }

  break_glass_condition = length(var.break_glass_role_arns) > 0 ? {
    Condition = { ArnNotLike = { "aws:PrincipalArn" = var.break_glass_role_arns } }
  } : {}

  scp_statements = concat(
    [
      merge({
        Sid    = "DenyTamperingWithDetectionAndLogging"
        Effect = "Deny"
        Action = [
          "cloudtrail:StopLogging",
          "cloudtrail:DeleteTrail",
          "cloudtrail:UpdateTrail",
          "cloudtrail:PutEventSelectors",
          "guardduty:DeleteDetector",
          "guardduty:UpdateDetector",
          "config:DeleteConfigurationRecorder",
          "config:StopConfigurationRecorder",
          "config:DeleteDeliveryChannel",
          "securityhub:DisableSecurityHub",
          "securityhub:BatchDisableStandards"
        ]
        Resource = "*"
      }, local.break_glass_condition),
      merge({
        Sid    = "DenyWeakeningS3PublicAccessBlock"
        Effect = "Deny"
        Action = [
          "s3:PutAccountPublicAccessBlock",
          "s3:PutBucketPublicAccessBlock",
          "s3:DeletePublicAccessBlock"
        ]
        Resource = "*"
      }, local.break_glass_condition),
      {
        Sid      = "DenyLeavingTheOrganization"
        Effect   = "Deny"
        Action   = ["organizations:LeaveOrganization"]
        Resource = "*"
      }
    ],
    var.deny_new_access_keys ? [
      merge({
        Sid      = "DenyNewIamAccessKeys"
        Effect   = "Deny"
        Action   = ["iam:CreateAccessKey"]
        Resource = "*"
      }, local.break_glass_condition)
    ] : []
  )
}

data "aws_caller_identity" "management" {
  provider = aws.management
}

data "aws_organizations_organization" "current" {
  count    = local.org
  provider = aws.management
}

# =====================================================================
# KMS key and bucket for the organisation trail (management account)
# =====================================================================
data "aws_iam_policy_document" "trail_key" {
  count = local.org

  statement {
    sid       = "AccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.management.account_id}:root"]
    }
  }

  statement {
    sid       = "AllowCloudTrailEncrypt"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:aws:cloudtrail:*:${data.aws_caller_identity.management.account_id}:trail/*"]
    }
  }
}

resource "aws_kms_key" "trail" {
  count                   = local.org
  provider                = aws.management
  description             = "${var.name_prefix} organisation trail encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.trail_key[0].json
  tags                    = local.common_tags
}

resource "aws_kms_alias" "trail" {
  count         = local.org
  provider      = aws.management
  name          = "alias/${var.name_prefix}-org-trail"
  target_key_id = aws_kms_key.trail[0].key_id
}

resource "aws_s3_bucket" "trail" {
  count    = local.org
  provider = aws.management
  bucket   = "${var.name_prefix}-org-trail-${data.aws_caller_identity.management.account_id}"
  tags     = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "trail" {
  count                   = local.org
  provider                = aws.management
  bucket                  = aws_s3_bucket.trail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "trail" {
  count    = local.org
  provider = aws.management
  bucket   = aws_s3_bucket.trail[0].id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "trail" {
  count    = local.org
  provider = aws.management
  bucket   = aws_s3_bucket.trail[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  count    = local.org
  provider = aws.management
  bucket   = aws_s3_bucket.trail[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.trail[0].arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  count    = local.org
  provider = aws.management
  bucket   = aws_s3_bucket.trail[0].id

  rule {
    id     = "retain-logs-then-expire"
    status = "Enabled"
    filter {}

    expiration {
      days = var.log_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }

  depends_on = [aws_s3_bucket_versioning.trail]
}

data "aws_iam_policy_document" "trail_bucket" {
  count = local.org

  statement {
    sid       = "CloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail[0].arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.management.account_id}:trail/${local.trail_name}"]
    }
  }

  statement {
    sid     = "CloudTrailWrite"
    effect  = "Allow"
    actions = ["s3:PutObject"]
    resources = [
      "${aws_s3_bucket.trail[0].arn}/AWSLogs/${data.aws_caller_identity.management.account_id}/*",
      "${aws_s3_bucket.trail[0].arn}/AWSLogs/${data.aws_organizations_organization.current[0].id}/*"
    ]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.management.account_id}:trail/${local.trail_name}"]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.trail[0].arn, "${aws_s3_bucket.trail[0].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  count    = local.org
  provider = aws.management
  bucket   = aws_s3_bucket.trail[0].id
  policy   = data.aws_iam_policy_document.trail_bucket[0].json

  depends_on = [aws_s3_bucket_public_access_block.trail]
}

resource "aws_cloudtrail" "org" {
  count    = local.org
  provider = aws.management

  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail[0].id
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.trail[0].arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  tags       = local.common_tags
  depends_on = [aws_s3_bucket_policy.trail]
}

# =====================================================================
# Guardrail SCP (tamper protection)
# =====================================================================
resource "aws_organizations_policy" "guardrails" {
  count       = local.org
  provider    = aws.management
  name        = "${var.name_prefix}-security-guardrails"
  description = "Protects logging, detection and public-access settings (DPDPA Rule 6 visibility and access control)."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version   = "2012-10-17"
    Statement = local.scp_statements
  })

  tags = local.common_tags
}

resource "aws_organizations_policy_attachment" "guardrails" {
  for_each  = var.enable_org_services ? toset(var.guardrail_target_ids) : toset([])
  provider  = aws.management
  policy_id = aws_organizations_policy.guardrails[0].id
  target_id = each.value
}

# =====================================================================
# GuardDuty: delegated administrator and organisation auto-enable
# =====================================================================
resource "aws_guardduty_organization_admin_account" "this" {
  count            = local.org
  provider         = aws.management
  admin_account_id = var.security_account_id
}

resource "aws_guardduty_detector" "security" {
  count                        = local.org
  provider                     = aws.security
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = local.common_tags
}

resource "aws_guardduty_detector_feature" "security" {
  for_each = var.enable_org_services ? toset([
    "S3_DATA_EVENTS",
    "EBS_MALWARE_PROTECTION",
    "RDS_LOGIN_EVENTS",
    "LAMBDA_NETWORK_LOGS"
  ]) : toset([])

  provider    = aws.security
  detector_id = aws_guardduty_detector.security[0].id
  name        = each.value
  status      = "ENABLED"
}

resource "aws_guardduty_organization_configuration" "this" {
  count                            = local.org
  provider                         = aws.security
  detector_id                      = aws_guardduty_detector.security[0].id
  auto_enable_organization_members = "ALL"

  depends_on = [aws_guardduty_organization_admin_account.this]
}

resource "aws_guardduty_organization_configuration_feature" "this" {
  for_each = var.enable_org_services ? toset([
    "S3_DATA_EVENTS",
    "EBS_MALWARE_PROTECTION",
    "RDS_LOGIN_EVENTS",
    "LAMBDA_NETWORK_LOGS"
  ]) : toset([])

  provider    = aws.security
  detector_id = aws_guardduty_detector.security[0].id
  name        = each.value
  auto_enable = "ALL"

  depends_on = [aws_guardduty_organization_configuration.this]
}

# =====================================================================
# Security Hub CSPM: delegated administrator, standards, central policy
# =====================================================================
resource "aws_securityhub_account" "management" {
  count                    = local.org
  provider                 = aws.management
  enable_default_standards = false
}

resource "aws_securityhub_organization_admin_account" "this" {
  count            = local.org
  provider         = aws.management
  admin_account_id = var.security_account_id

  depends_on = [aws_securityhub_account.management]
}

resource "aws_securityhub_account" "security" {
  count                    = local.org
  provider                 = aws.security
  enable_default_standards = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls     = true

  depends_on = [aws_securityhub_organization_admin_account.this]
}

resource "aws_securityhub_finding_aggregator" "this" {
  count        = local.org
  provider     = aws.security
  linking_mode = "ALL_REGIONS"

  depends_on = [aws_securityhub_account.security]
}

resource "aws_securityhub_organization_configuration" "this" {
  count                 = local.org
  provider              = aws.security
  auto_enable           = false
  auto_enable_standards = "NONE"

  organization_configuration {
    configuration_type = "CENTRAL"
  }

  depends_on = [aws_securityhub_finding_aggregator.this]
}

resource "aws_securityhub_configuration_policy" "baseline" {
  count       = local.org
  provider    = aws.security
  name        = "${var.name_prefix}-dpdpa-baseline"
  description = "Enables the AWS Foundational Security Best Practices and CIS AWS Foundations standards organisation-wide."

  configuration_policy {
    service_enabled       = true
    enabled_standard_arns = values(local.standards)

    security_controls_configuration {
      disabled_control_identifiers = []
    }
  }

  depends_on = [aws_securityhub_organization_configuration.this]
}

resource "aws_securityhub_configuration_policy_association" "root" {
  count     = local.org
  provider  = aws.security
  target_id = data.aws_organizations_organization.current[0].roots[0].id
  policy_id = aws_securityhub_configuration_policy.baseline[0].id
}
