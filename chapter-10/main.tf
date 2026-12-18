data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  tags = merge(var.tags, {
    Programme = "dpdpa"
    Component = "breach-alert-pipeline"
  })

  event_patterns = {
    guardduty = {
      source        = ["aws.guardduty"]
      "detail-type" = ["GuardDuty Finding"]
      detail = {
        severity = [{ numeric = [">=", var.guardduty_min_severity] }]
      }
    }
    macie = {
      source        = ["aws.macie"]
      "detail-type" = ["Macie Finding"]
    }
    securityhub = {
      source        = ["aws.securityhub"]
      "detail-type" = ["Security Hub Findings - Imported"]
      detail = {
        findings = {
          Severity    = { Label = ["HIGH", "CRITICAL"] }
          Workflow    = { Status = ["NEW"] }
          RecordState = ["ACTIVE"]
        }
      }
    }
    manual = {
      source        = ["custom.privacy"]
      "detail-type" = ["PersonalDataBreachReport"]
    }
  }
}

############################
# KMS key (SNS, evidence)
############################
data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "EnableIamPolicies"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "breach" {
  description             = "${var.name_prefix} breach pipeline and evidence"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = local.tags
}

resource "aws_kms_alias" "breach" {
  name          = "alias/${var.name_prefix}-breach"
  target_key_id = aws_kms_key.breach.key_id
}

############################
# Evidence bucket
############################
resource "aws_s3_bucket" "evidence" {
  bucket              = "${var.name_prefix}-breach-evidence-${local.account_id}-${var.aws_region}"
  object_lock_enabled = var.evidence_object_lock_days > 0
  tags                = local.tags
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.breach.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  count  = var.evidence_object_lock_days > 0 ? 1 : 0
  bucket = aws_s3_bucket.evidence.id

  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.evidence_object_lock_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.evidence]
}

data "aws_iam_policy_document" "evidence_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]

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

resource "aws_s3_bucket_policy" "evidence" {
  bucket     = aws_s3_bucket.evidence.id
  policy     = data.aws_iam_policy_document.evidence_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

############################
# SNS topic + subscriptions
############################
resource "aws_sns_topic" "breach" {
  name              = "${var.name_prefix}-breach-alerts"
  kms_master_key_id = aws_kms_key.breach.arn
  tags              = local.tags
}

resource "aws_sns_topic_subscription" "email" {
  for_each  = toset(var.alert_emails)
  topic_arn = aws_sns_topic.breach.arn
  protocol  = "email"
  endpoint  = each.value
}

############################
# Lambda: notification clock + draft report
############################
data "archive_file" "clock" {
  type        = "zip"
  source_file = "${path.module}/lambda/breach_clock.py"
  output_path = "${path.module}/build/breach_clock.zip"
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

resource "aws_iam_role" "lambda" {
  name               = "${var.name_prefix}-breach-clock-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy_attachment" "lambda_basic" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "lambda_inline" {
  statement {
    sid       = "WriteDraftReports"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/drafts/*"]
  }

  statement {
    sid       = "UseEvidenceKey"
    actions   = ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt"]
    resources = [aws_kms_key.breach.arn]
  }
}

resource "aws_iam_role_policy" "lambda_inline" {
  name   = "draft-report-writer"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda_inline.json
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}-breach-clock"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "clock" {
  function_name    = "${var.name_prefix}-breach-clock"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "breach_clock.lambda_handler"
  filename         = data.archive_file.clock.output_path
  source_code_hash = data.archive_file.clock.output_base64sha256
  timeout          = 30
  memory_size      = 256

  environment {
    variables = {
      DRAFT_BUCKET         = aws_s3_bucket.evidence.id
      KMS_KEY_ARN          = aws_kms_key.breach.arn
      APPLICABLE_REGIMES   = join(",", var.applicable_regimes)
      CLOCK_OVERRIDES_JSON = var.clock_overrides_json
      LOG_LEVEL            = "INFO"
    }
  }

  tags       = local.tags
  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy_attachment.lambda_basic]
}

############################
# Incident Manager
############################
resource "aws_ssmincidents_replication_set" "this" {
  count = var.create_replication_set ? 1 : 0

  region {
    name = var.aws_region
  }
}

resource "aws_ssmincidents_response_plan" "breach" {
  name         = "${var.name_prefix}-personal-data-breach"
  display_name = "Personal data breach"
  engagements  = var.engagement_contact_arns

  incident_template {
    title   = "Potential personal data breach"
    impact  = 2
    summary = "Potential personal data breach raised by the breach-triage pipeline. DPO to confirm awareness time and notifiability."
  }

  tags       = local.tags
  depends_on = [aws_ssmincidents_replication_set.this]
}

############################
# Step Functions
############################
resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/aws/vendedlogs/states/${var.name_prefix}-breach-triage"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

data "aws_iam_policy_document" "sfn_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${var.name_prefix}-breach-triage-sfn"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "sfn_inline" {
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.clock.arn]
  }

  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.breach.arn]
  }

  statement {
    actions   = ["ssm-incidents:StartIncident"]
    resources = [aws_ssmincidents_response_plan.breach.arn]
  }

  statement {
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.breach.arn]
  }

  statement {
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
      "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
      "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
      "xray:PutTraceSegments", "xray:PutTelemetryRecords"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "sfn_inline" {
  name   = "triage-permissions"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn_inline.json
}

locals {
  state_machine = {
    Comment = "Personal data breach triage: compute clocks, open incident, alert humans."
    StartAt = "ComputeClock"
    States = {
      ComputeClock = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.clock.arn
          "Payload.$"  = "$"
        }
        OutputPath = "$.Payload"
        Retry = [{
          ErrorEquals = [
            "Lambda.ServiceException", "Lambda.AWSLambdaException",
            "Lambda.SdkClientException", "Lambda.TooManyRequestsException"
          ]
          IntervalSeconds = 2
          MaxAttempts     = 3
          BackoffRate     = 2
        }]
        Catch = [{
          ErrorEquals = ["States.ALL"]
          ResultPath  = "$.error"
          Next        = "PublishAlertFallback"
        }]
        Next = "IsPotentialBreach"
      }

      IsPotentialBreach = {
        Type = "Choice"
        Choices = [{
          Variable      = "$.requires_incident"
          BooleanEquals = true
          Next          = "StartIncident"
        }]
        Default = "PublishAlert"
      }

      StartIncident = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::aws-sdk:ssmincidents:startIncident"
        Parameters = {
          ResponsePlanArn = aws_ssmincidents_response_plan.breach.arn
          "Title.$"       = "$.title"
          "Impact.$"      = "$.impact"
          TriggerDetails = {
            "Source.$"    = "$.source"
            "Timestamp.$" = "$.detected_epoch"
          }
        }
        ResultPath = "$.incident"
        Catch = [{
          ErrorEquals = ["States.ALL"]
          ResultPath  = "$.incident_error"
          Next        = "PublishAlert"
        }]
        Next = "PublishAlert"
      }

      PublishAlert = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.breach.arn
          "Subject.$" = "$.sns_subject"
          "Message.$" = "$.sns_message"
        }
        End = true
      }

      PublishAlertFallback = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.breach.arn
          Subject     = "Breach pipeline degraded: manual triage required"
          "Message.$" = "States.JsonToString($)"
        }
        End = true
      }
    }
  }
}

resource "aws_sfn_state_machine" "breach" {
  name       = "${var.name_prefix}-breach-triage"
  role_arn   = aws_iam_role.sfn.arn
  type       = "STANDARD"
  definition = jsonencode(local.state_machine)

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = false
    level                  = "ERROR"
  }

  tracing_configuration {
    enabled = true
  }

  tags       = local.tags
  depends_on = [aws_iam_role_policy.sfn_inline]
}

############################
# EventBridge -> Step Functions
############################
resource "aws_sqs_queue" "dlq" {
  name                    = "${var.name_prefix}-breach-events-dlq"
  sqs_managed_sse_enabled = true
  message_retention_seconds = 1209600
  tags                    = local.tags
}

resource "aws_cloudwatch_event_rule" "breach" {
  for_each      = local.event_patterns
  name          = "${var.name_prefix}-${each.key}-to-breach-triage"
  description   = "Route ${each.key} signals into breach triage"
  event_pattern = jsonencode(each.value)
  tags          = local.tags
}

data "aws_iam_policy_document" "events_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "events" {
  name               = "${var.name_prefix}-breach-events-invoke"
  assume_role_policy = data.aws_iam_policy_document.events_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "events_inline" {
  statement {
    actions   = ["states:StartExecution"]
    resources = [aws_sfn_state_machine.breach.arn]
  }
}

resource "aws_iam_role_policy" "events_inline" {
  name   = "start-triage"
  role   = aws_iam_role.events.id
  policy = data.aws_iam_policy_document.events_inline.json
}

data "aws_iam_policy_document" "dlq" {
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [for r in aws_cloudwatch_event_rule.breach : r.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id
  policy    = data.aws_iam_policy_document.dlq.json
}

resource "aws_cloudwatch_event_target" "sfn" {
  for_each = aws_cloudwatch_event_rule.breach
  rule     = each.value.name
  arn      = aws_sfn_state_machine.breach.arn
  role_arn = aws_iam_role.events.arn

  dead_letter_config {
    arn = aws_sqs_queue.dlq.arn
  }

  retry_policy {
    maximum_event_age_in_seconds = 3600
    maximum_retry_attempts       = 5
  }
}
