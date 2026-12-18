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

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = var.tags
  }
}

############################ Variables ############################

variable "aws_region" {
  type    = string
  default = "ap-south-1" # Mumbai; use ap-south-2 (Hyderabad) for a DR copy
}

variable "name_prefix" {
  type    = string
  default = "kk-rights"
}

variable "ses_from_address" {
  type = string
}

variable "alert_email" {
  type = string
}

variable "internal_sla_days" {
  type    = number
  default = 30 # policy choice, not a statutory figure
}

variable "outer_sla_days" {
  type    = number
  default = 90 # treat as the Rule 14(3) ceiling; verify against the gazette
}

variable "verify_wait_days" {
  type    = number
  default = 14
}

variable "record_retention_days" {
  type    = number
  default = 1095 # set from the Chapter 8 retention schedule
}

variable "pack_ttl_days" {
  type    = number
  default = 30
}

variable "worker_source_dir" {
  type    = string
  default = "./lambda_src"
}

variable "target_table_arns" {
  type        = list(string)
  default     = []
  description = "DynamoDB tables the dynamodb connector may query/modify."
}

variable "datalake_bucket_arns" {
  type        = list(string)
  default     = []
  description = "S3 buckets behind Athena tables the worker may read/modify."
}

variable "athena_workgroup" {
  type    = string
  default = "primary"
}

variable "web_origins" {
  type    = list(string)
  default = []
}

variable "enable_test_auth" {
  type    = bool
  default = false # enable only in non-production
}

variable "tags" {
  type = map(string)
  default = {
    system = "dpdpa-rights-portal"
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  partition = data.aws_partition.current.partition
  account   = data.aws_caller_identity.current.account_id
  fn_name   = "${var.name_prefix}-worker"
  sfn_name  = "${var.name_prefix}-workflow"
  sfn_arn   = "arn:${local.partition}:states:${var.aws_region}:${local.account}:stateMachine:${local.sfn_name}"

  routes = {
    "POST /requests"                    = true
    "GET /requests/{id}"                = true
    "GET /requests/{id}/pack"           = true
    "POST /public/requests"             = false
    "POST /public/requests/{id}/verify" = false
  }
}

############################ Keys and secrets ############################

resource "aws_kms_key" "rights" {
  description             = "${var.name_prefix} data key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "rights" {
  name          = "alias/${var.name_prefix}"
  target_key_id = aws_kms_key.rights.key_id
}

resource "aws_secretsmanager_secret" "hmac" {
  name                    = "${var.name_prefix}/identifier-hmac-key"
  kms_key_id              = aws_kms_key.rights.arn
  recovery_window_in_days = 7
  # The value is set out-of-band (see the CLI plan); never in Terraform state.
}

############################ Data stores ############################

resource "aws_dynamodb_table" "requests" {
  name         = "${var.name_prefix}-requests"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }
  attribute {
    name = "status"
    type = "S"
  }
  attribute {
    name = "due_at"
    type = "S"
  }
  attribute {
    name = "subject_key"
    type = "S"
  }
  attribute {
    name = "created_at"
    type = "S"
  }

  global_secondary_index {
    name            = "by_status_due"
    hash_key        = "status"
    range_key       = "due_at"
    projection_type = "ALL"
  }

  global_secondary_index {
    name            = "by_subject"
    hash_key        = "subject_key"
    range_key       = "created_at"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.rights.arn
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

resource "aws_dynamodb_table" "registry" {
  name         = "${var.name_prefix}-system-registry"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "system_id"

  attribute {
    name = "system_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.rights.arn
  }
}

resource "aws_dynamodb_table" "identity" {
  name         = "${var.name_prefix}-identity-index"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "identifier_hash"

  attribute {
    name = "identifier_hash"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.rights.arn
  }
}

resource "aws_s3_bucket" "packs" {
  bucket_prefix = "${var.name_prefix}-packs-"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "packs" {
  bucket                  = aws_s3_bucket.packs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "packs" {
  bucket = aws_s3_bucket.packs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.rights.arn
    }
    bucket_key_enabled = true
  }
}

# Versioning is deliberately off so lifecycle expiry really removes packs.
resource "aws_s3_bucket_lifecycle_configuration" "packs" {
  bucket = aws_s3_bucket.packs.id

  rule {
    id     = "expire-packs"
    status = "Enabled"
    filter {
      prefix = "packs/"
    }
    expiration {
      days = var.pack_ttl_days
    }
  }

  rule {
    id     = "expire-scratch"
    status = "Enabled"
    filter {
      prefix = "work/"
    }
    expiration {
      days = 1
    }
  }

  rule {
    id     = "expire-athena-results"
    status = "Enabled"
    filter {
      prefix = "athena-results/"
    }
    expiration {
      days = 1
    }
  }

  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

data "aws_iam_policy_document" "packs_tls" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.packs.arn, "${aws_s3_bucket.packs.arn}/*"]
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

resource "aws_s3_bucket_policy" "packs" {
  bucket     = aws_s3_bucket.packs.id
  policy     = data.aws_iam_policy_document.packs_tls.json
  depends_on = [aws_s3_bucket_public_access_block.packs]
}

############################ Identity and API ############################

resource "aws_cognito_user_pool" "portal" {
  name                     = "${var.name_prefix}-portal"
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  mfa_configuration        = "OPTIONAL"

  software_token_mfa_configuration {
    enabled = true
  }

  password_policy {
    minimum_length    = 12
    require_lowercase = true
    require_uppercase = true
    require_numbers   = true
    require_symbols   = true
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }
}

resource "aws_cognito_user_pool_client" "portal" {
  name                          = "${var.name_prefix}-web"
  user_pool_id                  = aws_cognito_user_pool.portal.id
  generate_secret               = false
  prevent_user_existence_errors = "ENABLED"
  explicit_auth_flows = concat(
    ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    var.enable_test_auth ? ["ALLOW_ADMIN_USER_PASSWORD_AUTH"] : []
  )
  access_token_validity  = 60
  id_token_validity      = 60
  refresh_token_validity  = 1
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "days"
  }
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/apigateway/${var.name_prefix}"
  retention_in_days = 365
}

resource "aws_apigatewayv2_api" "portal" {
  name          = "${var.name_prefix}-api"
  protocol_type = "HTTP"

  dynamic "cors_configuration" {
    for_each = length(var.web_origins) > 0 ? [1] : []
    content {
      allow_origins = var.web_origins
      allow_methods = ["GET", "POST"]
      allow_headers = ["authorization", "content-type"]
      max_age       = 600
    }
  }
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.portal.id
  name             = "cognito"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  jwt_configuration {
    audience = [aws_cognito_user_pool_client.portal.id]
    issuer   = "https://${aws_cognito_user_pool.portal.endpoint}"
  }
}

resource "aws_apigatewayv2_integration" "worker" {
  api_id                 = aws_apigatewayv2_api.portal.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.worker.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "r" {
  for_each           = local.routes
  api_id             = aws_apigatewayv2_api.portal.id
  route_key          = each.key
  target             = "integrations/${aws_apigatewayv2_integration.worker.id}"
  authorization_type = each.value ? "JWT" : "NONE"
  authorizer_id      = each.value ? aws_apigatewayv2_authorizer.jwt.id : null
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.portal.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 50
    throttling_rate_limit  = 20
  }

  # No IP, no body: access logs must not become a second personal-data store.
  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api.arn
    format = jsonencode({
      requestId = "$context.requestId"
      routeKey  = "$context.routeKey"
      status    = "$context.status"
      latencyMs = "$context.responseLatency"
    })
  }
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowHttpApiInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.worker.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.portal.execution_arn}/*/*"
}

############################ Worker Lambda ############################

resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "alerts_email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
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

data "aws_iam_policy_document" "worker" {
  statement {
    sid       = "RequestsTable"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.requests.arn, "${aws_dynamodb_table.requests.arn}/index/*"]
  }

  statement {
    sid       = "RegistryAndIdentityRead"
    actions   = ["dynamodb:GetItem", "dynamodb:Scan"]
    resources = [aws_dynamodb_table.registry.arn, aws_dynamodb_table.identity.arn]
  }

  dynamic "statement" {
    for_each = length(var.target_table_arns) > 0 ? [1] : []
    content {
      sid       = "ConnectorTables"
      actions   = ["dynamodb:Query", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:BatchWriteItem"]
      resources = concat(var.target_table_arns, [for a in var.target_table_arns : "${a}/index/*"])
    }
  }

  statement {
    sid = "AthenaQueries"
    actions = [
      "athena:StartQueryExecution", "athena:GetQueryExecution",
      "athena:GetQueryResults", "athena:StopQueryExecution"
    ]
    resources = ["arn:${local.partition}:athena:${var.aws_region}:${local.account}:workgroup/${var.athena_workgroup}"]
  }

  statement {
    sid       = "GlueCatalogRead"
    actions   = ["glue:GetDatabase", "glue:GetTable", "glue:GetPartitions"]
    resources = ["*"] # scope to specific catalog/database ARNs in production
  }

  dynamic "statement" {
    for_each = length(var.datalake_bucket_arns) > 0 ? [1] : []
    content {
      sid = "DataLakeObjects"
      actions = [
        "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
        "s3:ListBucket", "s3:GetBucketLocation"
      ]
      resources = concat(var.datalake_bucket_arns, [for b in var.datalake_bucket_arns : "${b}/*"])
    }
  }

  statement {
    sid       = "PackBucket"
    actions   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.packs.arn, "${aws_s3_bucket.packs.arn}/*"]
  }

  statement {
    sid       = "Kms"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.rights.arn]
  }

  statement {
    sid       = "HmacSecret"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.hmac.arn]
  }

  statement {
    sid       = "SendMail"
    actions   = ["ses:SendEmail"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "ses:FromAddress"
      values   = [var.ses_from_address]
    }
  }

  statement {
    sid       = "TaskCallbacks"
    actions   = ["states:SendTaskSuccess", "states:SendTaskFailure"]
    resources = ["*"]
  }

  statement {
    sid       = "StartWorkflow"
    actions   = ["states:StartExecution"]
    resources = [local.sfn_arn]
  }

  statement {
    sid       = "Alerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role" "worker" {
  name               = "${var.name_prefix}-worker"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "worker" {
  name   = "worker"
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker.json
}

resource "aws_iam_role_policy_attachment" "worker_logs" {
  role       = aws_iam_role.worker.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/aws/lambda/${local.fn_name}"
  retention_in_days = 365
}

data "archive_file" "worker" {
  type        = "zip"
  source_dir  = var.worker_source_dir
  output_path = "${path.module}/worker.zip"
}

resource "aws_lambda_function" "worker" {
  function_name    = local.fn_name
  role             = aws_iam_role.worker.arn
  runtime          = "python3.12"
  handler          = "rights_worker.lambda_handler"
  filename         = data.archive_file.worker.output_path
  source_code_hash = data.archive_file.worker.output_base64sha256
  timeout          = 300
  memory_size      = 512

  environment {
    variables = {
      REQUESTS_TABLE        = aws_dynamodb_table.requests.name
      REGISTRY_TABLE        = aws_dynamodb_table.registry.name
      IDENTITY_TABLE        = aws_dynamodb_table.identity.name
      PACK_BUCKET           = aws_s3_bucket.packs.bucket
      SES_FROM_ADDRESS      = var.ses_from_address
      HMAC_SECRET_ID        = aws_secretsmanager_secret.hmac.arn
      STATE_MACHINE_ARN     = local.sfn_arn
      ALERT_TOPIC_ARN       = aws_sns_topic.alerts.arn
      INTERNAL_SLA_DAYS     = tostring(var.internal_sla_days)
      OUTER_SLA_DAYS        = tostring(var.outer_sla_days)
      RECORD_RETENTION_DAYS = tostring(var.record_retention_days)
      PACK_URL_SECONDS      = "900"
      SLA_WARN_DAYS         = "5"
    }
  }

  depends_on = [aws_cloudwatch_log_group.worker, aws_iam_role_policy.worker]
}

############################ Workflow ############################

resource "aws_cloudwatch_log_group" "sfn" {
  name              = "/aws/vendedlogs/states/${local.sfn_name}"
  retention_in_days = 365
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

data "aws_iam_policy_document" "sfn" {
  statement {
    sid       = "InvokeWorker"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.worker.arn, "${aws_lambda_function.worker.arn}:*"]
  }
  statement {
    sid = "LogDelivery"
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
      "logs:DeleteLogDelivery", "logs:ListLogDeliveries", "logs:PutResourcePolicy",
      "logs:DescribeResourcePolicies", "logs:DescribeLogGroups"
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "sfn" {
  name               = "${var.name_prefix}-sfn"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
}

resource "aws_iam_role_policy" "sfn" {
  name   = "sfn"
  role   = aws_iam_role.sfn.id
  policy = data.aws_iam_policy_document.sfn.json
}

resource "aws_sfn_state_machine" "workflow" {
  name     = local.sfn_name
  role_arn = aws_iam_role.sfn.arn
  type     = "STANDARD"

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn.arn}:*"
    include_execution_data = false # keep personal data out of logs
    level                  = "ERROR"
  }

  definition = jsonencode({
    Comment = "Data Principal rights workflow"
    StartAt = "Verify"
    States = {
      Verify = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke.waitForTaskToken"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "verify"
            "request_id.$" = "$.request_id"
            "task_token.$" = "$$.Task.Token"
          }
        }
        TimeoutSeconds = var.verify_wait_days * 86400
        ResultPath     = "$.verification"
        Catch = [
          { ErrorEquals = ["States.Timeout"], ResultPath = "$.error", Next = "CloseUnverified" }
        ]
        Next = "CheckVerification"
      }

      CheckVerification = {
        Type = "Choice"
        Choices = [
          { Variable = "$.verification.status", StringEquals = "failed", Next = "CloseUnverified" },
          { Variable = "$.verification.status", StringEquals = "needs_human", Next = "ReviewIdentity" }
        ]
        Default = "Route"
      }

      ReviewIdentity = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke.waitForTaskToken"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "human_review"
            kind           = "identity"
            "request_id.$" = "$.request_id"
            "task_token.$" = "$$.Task.Token"
          }
        }
        TimeoutSeconds = var.outer_sla_days * 86400
        ResultPath     = "$.verification"
        Catch = [
          { ErrorEquals = ["States.Timeout"], ResultPath = "$.error", Next = "SlaBreach" }
        ]
        Next = "CheckVerification"
      }

      Route = {
        Type = "Choice"
        Choices = [
          { Variable = "$.request_type", StringEquals = "grievance", Next = "ReviewCase" },
          { Variable = "$.request_type", StringEquals = "nomination_register", Next = "ReviewCase" },
          { Variable = "$.request_type", StringEquals = "nomination_invoke", Next = "ReviewCase" }
        ]
        Default = "Discover"
      }

      Discover = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "discover"
            "request_id.$" = "$.request_id"
          }
        }
        ResultSelector = { "items.$" = "$.Payload.items" }
        ResultPath     = "$.plan"
        Retry = [
          {
            ErrorEquals     = ["Lambda.ServiceException", "Lambda.AWSLambdaException", "Lambda.SdkClientException", "Lambda.TooManyRequestsException"]
            IntervalSeconds = 2
            MaxAttempts     = 3
            BackoffRate     = 2
          }
        ]
        Next = "FanOut"
      }

      FanOut = {
        Type           = "Map"
        ItemsPath      = "$.plan.items"
        MaxConcurrency = 5
        ItemSelector = {
          "request_id.$" = "$.request_id"
          "item.$"       = "$$.Map.Item.Value"
        }
        ItemProcessor = {
          ProcessorConfig = { Mode = "INLINE" }
          StartAt         = "Execute"
          States = {
            Execute = {
              Type     = "Task"
              Resource = "arn:${local.partition}:states:::lambda:invoke"
              Parameters = {
                FunctionName = aws_lambda_function.worker.arn
                Payload = {
                  action         = "execute"
                  "request_id.$" = "$.request_id"
                  "item.$"       = "$.item"
                }
              }
              OutputPath = "$.Payload"
              Retry = [
                {
                  ErrorEquals     = ["Lambda.ServiceException", "Lambda.AWSLambdaException", "Lambda.SdkClientException", "Lambda.TooManyRequestsException"]
                  IntervalSeconds = 2
                  MaxAttempts     = 3
                  BackoffRate     = 2
                }
              ]
              Catch = [
                { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "MarkFailed" }
              ]
              End = true
            }
            MarkFailed = {
              Type = "Pass"
              Parameters = {
                "system_id.$" = "$.item.system_id"
                status        = "error"
                records       = 0
              }
              End = true
            }
          }
        }
        ResultPath = "$.results"
        Next       = "Compile"
      }

      Compile = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "compile"
            "request_id.$" = "$.request_id"
            "results.$"    = "$.results"
          }
        }
        ResultSelector = { "status.$" = "$.Payload.status" }
        ResultPath     = "$.pack"
        Next           = "CheckPack"
      }

      CheckPack = {
        Type = "Choice"
        Choices = [
          { Variable = "$.pack.status", StringEquals = "incomplete", Next = "ReviewCase" }
        ]
        Default = "Notify"
      }

      ReviewCase = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke.waitForTaskToken"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "human_review"
            kind           = "case"
            "request_id.$" = "$.request_id"
            "task_token.$" = "$$.Task.Token"
          }
        }
        TimeoutSeconds = var.outer_sla_days * 86400
        ResultPath     = "$.decision"
        Catch = [
          { ErrorEquals = ["States.Timeout"], ResultPath = "$.error", Next = "SlaBreach" }
        ]
        Next = "Notify"
      }

      Notify = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "notify"
            "request_id.$" = "$.request_id"
          }
        }
        End = true
      }

      CloseUnverified = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "close_unverified"
            "request_id.$" = "$.request_id"
          }
        }
        End = true
      }

      SlaBreach = {
        Type     = "Task"
        Resource = "arn:${local.partition}:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.worker.arn
          Payload = {
            action         = "sla_breach"
            "request_id.$" = "$.request_id"
          }
        }
        End = true
      }
    }
  })
}

############################ SLA sweep ############################

resource "aws_cloudwatch_event_rule" "sla_sweep" {
  name                = "${var.name_prefix}-sla-sweep"
  schedule_expression = "cron(30 3 * * ? *)" # 09:00 IST daily
}

resource "aws_cloudwatch_event_target" "sla_sweep" {
  rule  = aws_cloudwatch_event_rule.sla_sweep.name
  arn   = aws_lambda_function.worker.arn
  input = jsonencode({ action = "sla_sweep" })
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.worker.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sla_sweep.arn
}

############################ Outputs ############################

output "api_endpoint" {
  value = aws_apigatewayv2_api.portal.api_endpoint
}
output "requests_table" {
  value = aws_dynamodb_table.requests.name
}
output "registry_table" {
  value = aws_dynamodb_table.registry.name
}
output "identity_table" {
  value = aws_dynamodb_table.identity.name
}
output "pack_bucket" {
  value = aws_s3_bucket.packs.bucket
}
output "state_machine_arn" {
  value = aws_sfn_state_machine.workflow.arn
}
output "hmac_secret_id" {
  value = aws_secretsmanager_secret.hmac.arn
}
output "worker_function_name" {
  value = aws_lambda_function.worker.function_name
}
output "user_pool_id" {
  value = aws_cognito_user_pool.portal.id
}
output "client_id" {
  value = aws_cognito_user_pool_client.portal.id
}
