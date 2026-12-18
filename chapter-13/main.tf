data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  tags = merge(var.tags, {
    Programme = "dpdpa"
    Component = "parental-consent"
  })
}

############################
# KMS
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

resource "aws_kms_key" "consent" {
  description             = "${var.name_prefix} parental consent data"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = local.tags
}

############################
# DynamoDB
############################
resource "aws_dynamodb_table" "requests" {
  name         = "${var.name_prefix}-consent-requests"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl_epoch"
    enabled        = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.consent.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = local.tags
}

resource "aws_dynamodb_table" "records" {
  name                        = "${var.name_prefix}-consent-records"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "consent_id"
  deletion_protection_enabled = true

  attribute {
    name = "consent_id"
    type = "S"
  }

  attribute {
    name = "subject_id"
    type = "S"
  }

  attribute {
    name = "status"
    type = "S"
  }

  attribute {
    name = "expires_at_epoch"
    type = "N"
  }

  global_secondary_index {
    name            = "subject-index"
    hash_key        = "subject_id"
    projection_type = "ALL"
  }

  global_secondary_index {
    name            = "status-expiry-index"
    hash_key        = "status"
    range_key       = "expires_at_epoch"
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.consent.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = local.tags
}

############################
# SNS: consent events for downstream enforcement
############################
resource "aws_sns_topic" "events" {
  name              = "${var.name_prefix}-consent-events"
  kms_master_key_id = aws_kms_key.consent.arn
  tags              = local.tags
}

############################
# Lambda package and roles
############################
data "archive_file" "handler" {
  type        = "zip"
  source_file = "${path.module}/lambda/consent_handler.py"
  output_path = "${path.module}/build/consent_handler.zip"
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

resource "aws_iam_role" "consent" {
  name               = "${var.name_prefix}-consent-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy_attachment" "consent_basic" {
  role       = aws_iam_role.consent.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "aws_iam_policy_document" "consent_inline" {
  statement {
    sid     = "ConsentTables"
    actions = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [
      aws_dynamodb_table.requests.arn,
      aws_dynamodb_table.records.arn,
      "${aws_dynamodb_table.records.arn}/index/*"
    ]
  }

  statement {
    sid       = "KeyUse"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.consent.arn]
  }

  statement {
    sid       = "PublishEvents"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.events.arn]
  }

  statement {
    sid       = "ReadHmacSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.hmac_secret_arn]
  }

  statement {
    sid       = "ResumeWorkflow"
    actions   = ["states:SendTaskSuccess", "states:SendTaskFailure"]
    resources = ["*"]
  }

  statement {
    sid       = "CognitoUsers"
    actions   = ["cognito-idp:AdminGetUser", "cognito-idp:AdminUpdateUserAttributes"]
    resources = [aws_cognito_user_pool.this.arn]
  }

  statement {
    sid       = "ParentNotices"
    actions   = ["ses:SendEmail", "ses:GetSuppressedDestination"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "consent_inline" {
  name   = "consent-permissions"
  role   = aws_iam_role.consent.id
  policy = data.aws_iam_policy_document.consent_inline.json
}

resource "aws_cloudwatch_log_group" "consent" {
  name              = "/aws/lambda/${var.name_prefix}-consent"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "consent" {
  function_name    = "${var.name_prefix}-consent"
  role             = aws_iam_role.consent.arn
  runtime          = "python3.12"
  handler          = "consent_handler.lambda_handler"
  filename         = data.archive_file.handler.output_path
  source_code_hash = data.archive_file.handler.output_base64sha256
  timeout          = 60
  memory_size      = 256

  environment {
    variables = {
      REQUESTS_TABLE        = aws_dynamodb_table.requests.name
      RECORDS_TABLE         = aws_dynamodb_table.records.name
      EVENTS_TOPIC_ARN      = aws_sns_topic.events.arn
      USER_POOL_ID          = aws_cognito_user_pool.this.id
      HMAC_SECRET_ARN       = var.hmac_secret_arn
      PARENT_NOTICE_FROM    = "${var.notice_from_local_part}@${var.ses_from_domain}"
      VERIFICATION_BASE_URL = var.verification_base_url
      CONSENT_VALIDITY_DAYS = tostring(var.consent_validity_days)
      PENDING_TTL_DAYS      = tostring(var.pending_ttl_days)
      LOG_LEVEL             = "INFO"
    }
  }

  tags       = local.tags
  depends_on = [aws_cloudwatch_log_group.consent, aws_iam_role_policy_attachment.consent_basic]
}

############################
# Cognito: claims for enforcement
############################
resource "aws_iam_role" "pre_token" {
  name               = "${var.name_prefix}-pretoken-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy_attachment" "pre_token_basic" {
  role       = aws_iam_role.pre_token.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_cloudwatch_log_group" "pre_token" {
  name              = "/aws/lambda/${var.name_prefix}-pretoken"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "pre_token" {
  function_name    = "${var.name_prefix}-pretoken"
  role             = aws_iam_role.pre_token.arn
  runtime          = "python3.12"
  handler          = "consent_handler.pre_token_handler"
  filename         = data.archive_file.handler.output_path
  source_code_hash = data.archive_file.handler.output_base64sha256
  timeout          = 5
  memory_size      = 128
  tags             = local.tags
  depends_on       = [aws_cloudwatch_log_group.pre_token, aws_iam_role_policy_attachment.pre_token_basic]
}

resource "aws_cognito_user_pool" "this" {
  name                     = "${var.name_prefix}-users"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]

  schema {
    name                = "age_band"
    attribute_data_type = "String"
    mutable             = true
    required            = false

    string_attribute_constraints {
      min_length = 1
      max_length = 16
    }
  }

  schema {
    name                = "consent_state"
    attribute_data_type = "String"
    mutable             = true
    required            = false

    string_attribute_constraints {
      min_length = 1
      max_length = 16
    }
  }

  schema {
    name                = "consent_exp"
    attribute_data_type = "String"
    mutable             = true
    required            = false

    string_attribute_constraints {
      min_length = 1
      max_length = 12
    }
  }

  lambda_config {
    pre_token_generation_config {
      lambda_arn     = aws_lambda_function.pre_token.arn
      lambda_version = "V1_0"
    }
  }

  tags = local.tags
}

resource "aws_lambda_permission" "cognito_pre_token" {
  statement_id  = "AllowCognitoPreToken"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.pre_token.function_name
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = aws_cognito_user_pool.this.arn
}

resource "aws_cognito_user_pool_client" "app" {
  name                          = "${var.name_prefix}-app"
  user_pool_id                  = aws_cognito_user_pool.this.id
  generate_secret               = false
  explicit_auth_flows           = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors = "ENABLED"

  # Users must not be able to edit their own age or consent attributes.
  read_attributes  = ["email", "custom:age_band", "custom:consent_state", "custom:consent_exp"]
  write_attributes = ["preferred_username"]

  id_token_validity      = 15
  access_token_validity  = 15
  refresh_token_validity = 30

  token_validity_units {
    id_token      = "minutes"
    access_token  = "minutes"
    refresh_token = "days"
  }
}

############################
# Step Functions: consent workflow with callback, timeout, rejection
############################
resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/aws/vendedlogs/states/${var.name_prefix}-consent"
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
  name               = "${var.name_prefix}-consent-sfn"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "sfn_inline" {
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.consent.arn]
  }

  statement {
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
      "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
      "logs:DescribeResourcePolicies", "logs:DescribeLogGroups"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "sfn_inline" {
  name   = "consent-workflow"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn_inline.json
}

locals {
  retry_lambda = [{
    ErrorEquals = [
      "Lambda.ServiceException", "Lambda.AWSLambdaException",
      "Lambda.SdkClientException", "Lambda.TooManyRequestsException"
    ]
    IntervalSeconds = 2
    MaxAttempts     = 3
    BackoffRate     = 2
  }]

  invoke_resource = "arn:${local.partition}:states:::lambda:invoke"

  state_machine = {
    Comment = "Verifiable parental consent: request, notify, wait for parent, record, apply, or expire/deny."
    StartAt = "CreateRequest"
    States = {
      CreateRequest = {
        Type     = "Task"
        Resource = local.invoke_resource
        Parameters = {
          FunctionName = aws_lambda_function.consent.arn
          Payload = {
            action       = "create_request"
            "context.$" = "$"
          }
        }
        OutputPath = "$.Payload"
        Retry      = local.retry_lambda
        Next       = "NotifyAndWait"
      }

      NotifyAndWait = {
        Type           = "Task"
        Resource       = "${local.invoke_resource}.waitForTaskToken"
        TimeoutSeconds = var.pending_ttl_days * 86400
        Parameters = {
          FunctionName = aws_lambda_function.consent.arn
          Payload = {
            action        = "notify_parent"
            "context.$"   = "$"
            "task_token.$" = "$$.Task.Token"
          }
        }
        ResultPath = "$.verification"
        Catch = [
          {
            ErrorEquals = ["States.Timeout"]
            ResultPath  = "$.error"
            Next        = "ExpireRequest"
          },
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "DenyRequest"
          }
        ]
        Next = "RecordConsent"
      }

      RecordConsent = {
        Type     = "Task"
        Resource = local.invoke_resource
        Parameters = {
          FunctionName = aws_lambda_function.consent.arn
          Payload = {
            action       = "record_consent"
            "context.$" = "$"
          }
        }
        OutputPath = "$.Payload"
        Retry      = local.retry_lambda
        Next       = "ApplyEntitlements"
      }

      ApplyEntitlements = {
        Type     = "Task"
        Resource = local.invoke_resource
        Parameters = {
          FunctionName = aws_lambda_function.consent.arn
          Payload = {
            action       = "apply_entitlements"
            "context.$" = "$"
          }
        }
        OutputPath = "$.Payload"
        Retry      = local.retry_lambda
        End        = true
      }

      ExpireRequest = {
        Type     = "Task"
        Resource = local.invoke_resource
        Parameters = {
          FunctionName = aws_lambda_function.consent.arn
          Payload = {
            action       = "expire_request"
            "context.$" = "$"
          }
        }
        OutputPath = "$.Payload"
        Retry      = local.retry_lambda
        End        = true
      }

      DenyRequest = {
        Type     = "Task"
        Resource = local.invoke_resource
        Parameters = {
          FunctionName = aws_lambda_function.consent.arn
          Payload = {
            action       = "deny_request"
            "context.$" = "$"
          }
        }
        OutputPath = "$.Payload"
        Retry      = local.retry_lambda
        End        = true
      }
    }
  }
}

resource "aws_sfn_state_machine" "consent" {
  name       = "${var.name_prefix}-parental-consent"
  role_arn   = aws_iam_role.sfn.arn
  type       = "STANDARD"
  definition = jsonencode(local.state_machine)

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = false
    level                  = "ERROR"
  }

  tags       = local.tags
  depends_on = [aws_iam_role_policy.sfn_inline]
}

############################
# API Gateway (HTTP API): parent callback and revocation links
############################
resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/apigateway/${var.name_prefix}-consent"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_apigatewayv2_api" "consent" {
  name          = "${var.name_prefix}-consent-api"
  protocol_type = "HTTP"

  cors_configuration {
    allow_origins = [var.verification_base_url]
    allow_methods = ["POST", "OPTIONS"]
    allow_headers = ["content-type"]
    max_age       = 600
  }

  tags = local.tags
}

resource "aws_apigatewayv2_integration" "consent" {
  api_id                 = aws_apigatewayv2_api.consent.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.consent.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "callback" {
  api_id    = aws_apigatewayv2_api.consent.id
  route_key = "POST /consent/callback"
  target    = "integrations/${aws_apigatewayv2_integration.consent.id}"
}

resource "aws_apigatewayv2_route" "revoke" {
  api_id    = aws_apigatewayv2_api.consent.id
  route_key = "POST /consent/revoke"
  target    = "integrations/${aws_apigatewayv2_integration.consent.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.consent.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 25
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api.arn
    format = jsonencode({
      requestId = "$context.requestId"
      routeKey  = "$context.routeKey"
      status    = "$context.status"
    })
  }

  tags = local.tags
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowHttpApiInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.consent.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.consent.execution_arn}/*/*"
}

############################
# Scheduler: daily expiry sweep (02:00 IST = 20:30 UTC)
############################
data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name               = "${var.name_prefix}-consent-scheduler"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "scheduler_inline" {
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.consent.arn]
  }
}

resource "aws_iam_role_policy" "scheduler_inline" {
  name   = "invoke-sweep"
  role   = aws_iam_role.scheduler.id
  policy = data.aws_iam_policy_document.scheduler_inline.json
}

resource "aws_scheduler_schedule" "sweep" {
  name                         = "${var.name_prefix}-consent-expiry-sweep"
  schedule_expression          = "cron(30 20 * * ? *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.consent.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ action = "sweep_expiry" })

    retry_policy {
      maximum_retry_attempts       = 3
      maximum_event_age_in_seconds = 3600
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "consent_errors" {
  alarm_name          = "${var.name_prefix}-consent-lambda-errors"
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.events.arn]

  dimensions = {
    FunctionName = aws_lambda_function.consent.function_name
  }

  tags = local.tags
}
