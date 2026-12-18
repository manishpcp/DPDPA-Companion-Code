terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# ---------- CloudWatch Logs copy for near-real-time alarms (India region) ----------
resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/${var.trail_name}"
  retention_in_days = var.log_group_retention_days
}

data "aws_iam_policy_document" "trail_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "trail_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:*"]
  }
}

resource "aws_iam_role" "trail_logs" {
  name               = "${var.name_prefix}-trail-to-cloudwatch"
  assume_role_policy = data.aws_iam_policy_document.trail_assume.json
}

resource "aws_iam_role_policy" "trail_logs" {
  name   = "write-logs"
  role   = aws_iam_role.trail_logs.id
  policy = data.aws_iam_policy_document.trail_logs.json
}

# ---------- Organization trail ----------
resource "aws_cloudtrail" "org" {
  name                          = var.trail_name
  s3_bucket_name                = var.log_bucket_name
  s3_key_prefix                 = "cloudtrail"
  kms_key_id                    = var.log_kms_key_arn
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_logs.arn

  advanced_event_selector {
    name = "Management events"

    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  dynamic "advanced_event_selector" {
    for_each = var.s3_data_events ? [1] : []

    content {
      name = "S3 object-level events"

      field_selector {
        field  = "eventCategory"
        equals = ["Data"]
      }

      field_selector {
        field  = "resources.type"
        equals = ["AWS::S3::Object"]
      }
    }
  }
}

# ---------- Optional: organization event data store (existing CloudTrail Lake customers only) ----------
resource "aws_cloudtrail_event_data_store" "org" {
  count = var.enable_lake ? 1 : 0

  name                           = "${var.name_prefix}-org-events"
  organization_enabled           = true
  multi_region_enabled           = true
  retention_period               = var.lake_retention_days
  termination_protection_enabled = true
  kms_key_id                     = var.log_kms_key_arn

  advanced_event_selector {
    name = "Management events"

    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }
}

# ---------- Read-only role the security account's collector assumes ----------
data "aws_iam_policy_document" "audit_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.security_account_id}:role/${var.collector_role_name}"]
    }
  }
}

data "aws_iam_policy_document" "audit_read" {
  statement {
    sid = "ReadTrailHealth"
    actions = [
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:GetEventSelectors",
      "cloudtrail:GetInsightSelectors",
      "cloudtrail:ListTrails",
      "cloudtrail:ListEventDataStores",
      "cloudtrail:StartQuery",
      "cloudtrail:DescribeQuery",
      "cloudtrail:GetQueryResults",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "audit_read" {
  name               = "${var.name_prefix}-trail-audit-read"
  assume_role_policy = data.aws_iam_policy_document.audit_assume.json
}

resource "aws_iam_role_policy" "audit_read" {
  name   = "read-trail-health"
  role   = aws_iam_role.audit_read.id
  policy = data.aws_iam_policy_document.audit_read.json
}
