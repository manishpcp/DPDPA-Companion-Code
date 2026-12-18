terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    archive = {
      source = "hashicorp/archive"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  role_name = "${var.name_prefix}-evidence-collector"
}

# ---------- India-only key and locked evidence bucket ----------
resource "aws_kms_key" "evidence" {
  description             = "${var.name_prefix} compliance evidence (single-Region, India)"
  enable_key_rotation     = true
  multi_region            = false
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "evidence" {
  name          = "alias/${var.name_prefix}-evidence"
  target_key_id = aws_kms_key.evidence.key_id
}

resource "aws_s3_bucket" "evidence" {
  bucket              = "${var.name_prefix}-compliance-evidence-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    default_retention {
      mode = var.lock_mode
      days = var.lock_days + var.evidence_retention_extra_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.evidence]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------- Organization-wide Config aggregation (delegated administrator account) ----------
data "aws_iam_policy_document" "aggregator_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "aggregator" {
  name               = "${var.name_prefix}-config-aggregator"
  assume_role_policy = data.aws_iam_policy_document.aggregator_assume.json
}

resource "aws_iam_role_policy_attachment" "aggregator" {
  role       = aws_iam_role.aggregator.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSConfigRoleForOrganizations"
}

resource "aws_config_configuration_aggregator" "org" {
  name = "${var.name_prefix}-org-aggregator"

  organization_aggregation_source {
    all_regions = false
    regions     = var.allowed_regions
    role_arn    = aws_iam_role.aggregator.arn
  }

  depends_on = [aws_iam_role_policy_attachment.aggregator]
}

# ---------- Alerts ----------
resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-compliance-alerts"
  kms_master_key_id = aws_kms_key.evidence.arn
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------- Collector Lambda ----------
data "archive_file" "collector" {
  type        = "zip"
  source_dir  = "${path.module}/src"
  output_path = "${path.module}/build/evidence_collector.zip"
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "collector" {
  name               = local.role_name
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "collector" {
  statement {
    sid = "ReadControlSources"
    actions = [
      "config:DescribeComplianceByConfigRule",
      "config:DescribeAggregateComplianceByConfigRules",
      "config:DescribeConfigRules",
      "securityhub:GetFindings",
      "securityhub:GetEnabledStandards",
      "macie2:GetMacieSession",
      "macie2:GetFindingStatistics",
      "cloudtrail:ListEventDataStores",
      "cloudtrail:StartQuery",
      "cloudtrail:DescribeQuery",
      "cloudtrail:GetQueryResults",
      "kms:ListKeys",
      "kms:DescribeKey",
      "kms:GetKeyRotationStatus",
      "s3:GetBucketObjectLockConfiguration",
      "s3:GetBucketVersioning",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "WriteEvidence"
    actions   = ["s3:PutObject", "s3:ListBucket", "s3:GetObject"]
    resources = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
  }

  statement {
    sid       = "UseEvidenceKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"]
    resources = [aws_kms_key.evidence.arn]
  }

  statement {
    sid       = "Alert"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  dynamic "statement" {
    for_each = var.management_audit_role_arn == "" ? [] : [1]

    content {
      sid       = "AssumeManagementAuditRole"
      actions   = ["sts:AssumeRole"]
      resources = [var.management_audit_role_arn]
    }
  }
}

resource "aws_iam_role_policy" "collector" {
  name   = "collector"
  role   = aws_iam_role.collector.id
  policy = data.aws_iam_policy_document.collector.json
}

resource "aws_iam_role_policy_attachment" "collector_logs" {
  role       = aws_iam_role.collector.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_cloudwatch_log_group" "collector" {
  name              = "/aws/lambda/${local.role_name}"
  retention_in_days = 365
}

resource "aws_lambda_function" "collector" {
  function_name    = local.role_name
  role             = aws_iam_role.collector.arn
  runtime          = "python3.12"
  handler          = "evidence_collector.lambda_handler"
  filename         = data.archive_file.collector.output_path
  source_code_hash = data.archive_file.collector.output_base64sha256
  timeout          = 300
  memory_size      = 512

  environment {
    variables = {
      EVIDENCE_BUCKET         = aws_s3_bucket.evidence.id
      EVIDENCE_KMS_KEY_ARN    = aws_kms_key.evidence.arn
      ALERT_TOPIC_ARN         = aws_sns_topic.alerts.arn
      CONFIG_AGGREGATOR_NAME  = aws_config_configuration_aggregator.org.name
      MGMT_AUDIT_ROLE_ARN     = var.management_audit_role_arn
      CONFIG_RULE_PREFIX      = var.config_rule_name_prefix
      LOG_BUCKET_NAME         = var.log_bucket_name
      ALLOWED_REGIONS         = join(",", var.allowed_regions)
      LAKE_EDS_ID             = var.lake_event_data_store_id
      CONTROLS_FILE           = "controls.json"
    }
  }

  depends_on = [aws_cloudwatch_log_group.collector, aws_iam_role_policy_attachment.collector_logs]
}

resource "aws_cloudwatch_event_rule" "daily" {
  name                = "${var.name_prefix}-evidence-daily"
  schedule_expression = var.schedule_daily
}

resource "aws_cloudwatch_event_target" "daily" {
  rule  = aws_cloudwatch_event_rule.daily.name
  arn   = aws_lambda_function.collector.arn
  input = jsonencode({ mode = "daily" })
}

resource "aws_cloudwatch_event_rule" "monthly" {
  name                = "${var.name_prefix}-evidence-monthly"
  schedule_expression = var.schedule_monthly
}

resource "aws_cloudwatch_event_target" "monthly" {
  rule  = aws_cloudwatch_event_rule.monthly.name
  arn   = aws_lambda_function.collector.arn
  input = jsonencode({ mode = "monthly" })
}

resource "aws_lambda_permission" "daily" {
  statement_id  = "AllowDailyRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily.arn
}

resource "aws_lambda_permission" "monthly" {
  statement_id  = "AllowMonthlyRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.collector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.monthly.arn
}
