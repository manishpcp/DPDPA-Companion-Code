terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  tags = merge(
    {
      "dpdp:component" = "exemption-register"
      "dpdp:managed-by" = "terraform"
    },
    var.tags
  )
  scan_regions = length(var.scan_regions) > 0 ? var.scan_regions : [data.aws_region.current.name]
}

# ---------- Encryption ----------
resource "aws_kms_key" "register" {
  description             = "${var.name_prefix} exemption register and evidence"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  tags                    = local.tags
}

resource "aws_kms_alias" "register" {
  name          = "alias/${var.name_prefix}-exemption-register"
  target_key_id = aws_kms_key.register.key_id
}

# ---------- Register table ----------
resource "aws_dynamodb_table" "register" {
  name                        = "${var.name_prefix}-exemption-register"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "exemption_id"
  deletion_protection_enabled = true

  attribute {
    name = "exemption_id"
    type = "S"
  }

  attribute {
    name = "status"
    type = "S"
  }

  attribute {
    name = "expiry_date"
    type = "S"
  }

  global_secondary_index {
    name            = "status-expiry-index"
    hash_key        = "status"
    range_key       = "expiry_date"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.register.arn
  }

  tags = local.tags
}

# ---------- Evidence bucket (counsel memos, Second Schedule evidence, gazette extracts) ----------
resource "aws_s3_bucket" "evidence" {
  bucket              = "${var.name_prefix}-exemption-evidence-${data.aws_caller_identity.current.account_id}"
  object_lock_enabled = true
  tags                = local.tags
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
      mode = "GOVERNANCE"
      days = var.evidence_retention_days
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
      kms_master_key_id = aws_kms_key.register.arn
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

# ---------- Alerts ----------
resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-exemption-alerts"
  kms_master_key_id = aws_kms_key.register.arn
  tags              = local.tags
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---------- Daily expiry and tag-drift check ----------
data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/src/exemption_register.py"
  output_path = "${path.module}/build/exemption_register.zip"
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

resource "aws_iam_role" "checker" {
  name               = "${var.name_prefix}-exemption-checker"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "checker" {
  statement {
    sid       = "RegisterTable"
    actions   = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.register.arn, "${aws_dynamodb_table.register.arn}/index/*"]
  }

  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "ReadTags"
    actions   = ["tag:GetResources"]
    resources = ["*"]
  }

  statement {
    sid       = "UseKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.register.arn]
  }
}

resource "aws_iam_role_policy" "checker" {
  name   = "exemption-checker"
  role   = aws_iam_role.checker.id
  policy = data.aws_iam_policy_document.checker.json
}

resource "aws_iam_role_policy_attachment" "checker_logs" {
  role       = aws_iam_role.checker.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_cloudwatch_log_group" "checker" {
  name              = "/aws/lambda/${var.name_prefix}-exemption-checker"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "checker" {
  function_name    = "${var.name_prefix}-exemption-checker"
  role             = aws_iam_role.checker.arn
  runtime          = "python3.12"
  handler          = "exemption_register.lambda_handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 120
  memory_size      = 256

  environment {
    variables = {
      REGISTER_TABLE    = aws_dynamodb_table.register.name
      ALERT_TOPIC_ARN   = aws_sns_topic.alerts.arn
      WARN_DAYS         = tostring(var.warn_days)
      MAX_VALIDITY_DAYS = tostring(var.max_validity_days)
      SCAN_REGIONS      = join(",", local.scan_regions)
    }
  }

  depends_on = [aws_cloudwatch_log_group.checker, aws_iam_role_policy_attachment.checker_logs]
  tags       = local.tags
}

resource "aws_cloudwatch_event_rule" "daily" {
  name                = "${var.name_prefix}-exemption-daily"
  schedule_expression = var.schedule_expression
  tags                = local.tags
}

resource "aws_cloudwatch_event_target" "daily" {
  rule = aws_cloudwatch_event_rule.daily.name
  arn  = aws_lambda_function.checker.arn
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.checker.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily.arn
}

# ---------- Every in-scope store must declare its exemption flag ----------
resource "aws_config_config_rule" "exemption_flag" {
  count = var.enable_config_rule ? 1 : 0
  name  = "${var.name_prefix}-exemption-flag-declared"

  source {
    owner             = "AWS"
    source_identifier = "REQUIRED_TAGS"
  }

  scope {
    compliance_resource_types = [
      "AWS::S3::Bucket",
      "AWS::DynamoDB::Table",
      "AWS::RDS::DBInstance",
    ]
  }

  input_parameters = jsonencode({
    tag1Key   = "dpdp:exemption-flag"
    tag1Value = "none,registered"
  })
}

# ---------- Optional: ABAC policy for case investigators ----------
data "aws_iam_policy_document" "investigator" {
  count = var.case_bucket_arn == "" ? 0 : 1

  statement {
    sid       = "ReadOnlyOwnCaseObjects"
    actions   = ["s3:GetObject", "s3:GetObjectTagging"]
    resources = ["${var.case_bucket_arn}/*"]

    condition {
      test     = "StringEquals"
      variable = "s3:ExistingObjectTag/dpdp:case-id"
      values   = ["$${aws:PrincipalTag/dpdp:case-id}"]
    }

    condition {
      test     = "DateLessThan"
      variable = "aws:CurrentTime"
      values   = [var.case_access_not_after]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["true"]
    }
  }

  statement {
    sid    = "NoWritesOrDeletes"
    effect = "Deny"
    actions = [
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:PutObjectTagging",
      "s3:DeleteObjectTagging",
    ]
    resources = ["${var.case_bucket_arn}/*"]
  }
}

resource "aws_iam_policy" "investigator" {
  count       = var.case_bucket_arn == "" ? 0 : 1
  name        = "${var.name_prefix}-case-investigator-abac"
  description = "Read objects tagged with the caller's own case id until the expiry time."
  policy      = data.aws_iam_policy_document.investigator[0].json
  tags        = local.tags
}
