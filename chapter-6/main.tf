provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

locals {
  common_tags = merge(var.tags, {
    Module  = "consent-ledger"
    Purpose = "dpdpa-consent-evidence"
  })
  issuer = "https://cognito-idp.${var.aws_region}.amazonaws.com/${var.cognito_user_pool_id}"
}

# ---------------------------------------------------------------- KMS
data "aws_iam_policy_document" "kms_key" {
  statement {
    sid       = "AccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "ledger" {
  description             = "${var.name_prefix} consent ledger encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.kms_key.json
  tags                    = local.common_tags
}

resource "aws_kms_alias" "ledger" {
  name          = "alias/${var.name_prefix}-consent-ledger"
  target_key_id = aws_kms_key.ledger.key_id
}

# ---------------------------------------------------------------- DynamoDB ledger
resource "aws_dynamodb_table" "ledger" {
  name                        = "${var.name_prefix}-consent-ledger"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "subject_ref"
  range_key                   = "seq"
  deletion_protection_enabled = true

  attribute {
    name = "subject_ref"
    type = "S"
  }

  attribute {
    name = "seq"
    type = "N"
  }

  attribute {
    name = "purpose_id"
    type = "S"
  }

  attribute {
    name = "created_at"
    type = "S"
  }

  global_secondary_index {
    name               = "purpose-time-index"
    hash_key           = "purpose_id"
    range_key          = "created_at"
    projection_type    = "INCLUDE"
    non_key_attributes = ["event_type", "seq", "notice_version"]
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.ledger.arn
  }

  # No TTL: ledger retention is governed by your evidence-retention schedule, not by automatic expiry.

  tags = local.common_tags
}

# ---------------------------------------------------------------- Secret container for HMAC key
resource "aws_secretsmanager_secret" "hmac" {
  name        = "${var.name_prefix}/consent-ledger/hmac-key"
  description = "HMAC key used to pseudonymise subject identifiers in the consent ledger. Populate via CLI."
  kms_key_id  = aws_kms_key.ledger.arn
  tags        = local.common_tags
}

# ---------------------------------------------------------------- EventBridge and SQS fan-out
resource "aws_cloudwatch_event_bus" "consent" {
  name = "${var.name_prefix}-consent-events"
  tags = local.common_tags
}

resource "aws_sqs_queue" "withdrawal_dlq" {
  name                    = "${var.name_prefix}-consent-withdrawal-dlq"
  sqs_managed_sse_enabled = true
  message_retention_seconds = 1209600
  tags                    = local.common_tags
}

resource "aws_sqs_queue" "withdrawal" {
  name                       = "${var.name_prefix}-consent-withdrawal"
  sqs_managed_sse_enabled    = true
  visibility_timeout_seconds = 60
  message_retention_seconds  = 1209600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.withdrawal_dlq.arn
    maxReceiveCount     = 5
  })

  tags = local.common_tags
}

resource "aws_cloudwatch_event_rule" "withdrawal" {
  name           = "${var.name_prefix}-consent-withdrawn"
  event_bus_name = aws_cloudwatch_event_bus.consent.name

  event_pattern = jsonencode({
    source        = [var.event_source]
    "detail-type" = ["ConsentWithdrawn"]
  })

  tags = local.common_tags
}

data "aws_iam_policy_document" "queue_from_events" {
  statement {
    sid       = "AllowEventBridgeSend"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.withdrawal.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.withdrawal.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "withdrawal" {
  queue_url = aws_sqs_queue.withdrawal.id
  policy    = data.aws_iam_policy_document.queue_from_events.json
}

resource "aws_cloudwatch_event_target" "withdrawal_to_sqs" {
  rule           = aws_cloudwatch_event_rule.withdrawal.name
  event_bus_name = aws_cloudwatch_event_bus.consent.name
  target_id      = "withdrawal-queue"
  arn            = aws_sqs_queue.withdrawal.arn
}

# ---------------------------------------------------------------- Lambda role and policy
data "aws_iam_policy_document" "lambda_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${var.name_prefix}-consent-ledger-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.common_tags
}

data "aws_iam_policy_document" "lambda_permissions" {
  statement {
    sid       = "LedgerAppendAndRead"
    effect    = "Allow"
    actions   = ["dynamodb:PutItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.ledger.arn, "${aws_dynamodb_table.ledger.arn}/index/*"]
  }

  statement {
    sid       = "LedgerNoRewrite"
    effect    = "Deny"
    actions   = ["dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"]
    resources = [aws_dynamodb_table.ledger.arn]
  }

  statement {
    sid       = "LedgerKey"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.ledger.arn]
  }

  statement {
    sid       = "ReadHmacSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.hmac.arn]
  }

  statement {
    sid       = "PublishConsentEvents"
    effect    = "Allow"
    actions   = ["events:PutEvents"]
    resources = [aws_cloudwatch_event_bus.consent.arn]
  }

  statement {
    sid       = "WriteLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "consent-ledger-permissions"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda_permissions.json
}

# ---------------------------------------------------------------- Lambda
resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${var.name_prefix}-consent-ledger"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/lambda/handler.py"
  output_path = "${path.module}/build/consent_ledger.zip"
}

resource "aws_lambda_function" "ledger" {
  function_name    = "${var.name_prefix}-consent-ledger"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  timeout          = 10
  memory_size      = 256

  environment {
    variables = {
      TABLE_NAME        = aws_dynamodb_table.ledger.name
      EVENT_BUS_NAME    = aws_cloudwatch_event_bus.consent.name
      EVENT_SOURCE      = var.event_source
      HMAC_SECRET_ID    = aws_secretsmanager_secret.hmac.name
      ALLOWED_PURPOSES  = join(",", var.purpose_ids)
      PRIVACY_OPS_GROUP = var.privacy_ops_group
      LOG_LEVEL         = "INFO"
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
  tags       = local.common_tags
}

# ---------------------------------------------------------------- API Gateway (HTTP API + JWT)
resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${var.name_prefix}-consent-api"
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_apigatewayv2_api" "consent" {
  name          = "${var.name_prefix}-consent-api"
  protocol_type = "HTTP"
  tags          = local.common_tags
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.consent.id
  name             = "cognito-jwt"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]

  jwt_configuration {
    audience = [var.cognito_app_client_id]
    issuer   = local.issuer
  }
}

resource "aws_apigatewayv2_integration" "lambda" {
  api_id                 = aws_apigatewayv2_api.consent.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.ledger.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "post_consents" {
  api_id             = aws_apigatewayv2_api.consent.id
  route_key          = "POST /consents"
  target             = "integrations/${aws_apigatewayv2_integration.lambda.id}"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
}

resource "aws_apigatewayv2_route" "get_consents" {
  api_id             = aws_apigatewayv2_api.consent.id
  route_key          = "GET /consents/{subject_id}"
  target             = "integrations/${aws_apigatewayv2_integration.lambda.id}"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.jwt.id
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.consent.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 100
    throttling_rate_limit  = 50
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api_access.arn
    format = jsonencode({
      requestId    = "$context.requestId"
      routeKey     = "$context.routeKey"
      status       = "$context.status"
      requestTime  = "$context.requestTime"
      authorizerOk = "$context.authorizer.claims.sub"
    })
  }

  tags = local.common_tags
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowHttpApiInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ledger.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.consent.execution_arn}/*/*"
}

# ---------------------------------------------------------------- Alarms
resource "aws_cloudwatch_log_metric_filter" "propagation_failed" {
  name           = "${var.name_prefix}-withdrawal-propagation-failed"
  log_group_name = aws_cloudwatch_log_group.lambda.name
  pattern        = "WITHDRAWAL_PROPAGATION_FAILED"

  metric_transformation {
    name      = "WithdrawalPropagationFailed"
    namespace = "ConsentLedger"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "propagation_failed" {
  alarm_name          = "${var.name_prefix}-withdrawal-propagation-failed"
  namespace           = "ConsentLedger"
  metric_name         = "WithdrawalPropagationFailed"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_actions
  tags                = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "dlq_depth" {
  alarm_name          = "${var.name_prefix}-withdrawal-dlq-not-empty"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.withdrawal_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = var.alarm_actions
  tags                = local.common_tags
}
