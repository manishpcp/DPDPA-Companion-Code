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

variable "aws_region" {
  type        = string
  description = "Primary region (Mumbai by default; ap-south-2 Hyderabad for a secondary stack)."
  default     = "ap-south-1"
}

variable "name_prefix" {
  type    = string
  default = "kk-consent"
}

variable "data_fiduciary_id" {
  type        = string
  description = "Identifier the receiver expects in artefact.data_fiduciary_id."
}

variable "ledger_writer_function_arn" {
  type        = string
  description = "ARN of the adapter Lambda that appends to the Chapter 6 consent ledger (idempotent on event_id)."
}

variable "cryptography_layer_arns" {
  type        = list(string)
  description = "Lambda layer ARNs providing the 'cryptography' package for the Lambda runtime and architecture."
  default     = []
}

variable "cm_source_cidrs" {
  type        = list(string)
  description = "Optional allow-list of Consent Manager egress CIDRs. Empty means no IP restriction (sandbox)."
  default     = []
}

variable "rate_limit_per_5min" {
  type        = number
  description = "WAF rate limit per source IP per 5 minutes."
  default     = 2000
}

variable "alarm_emails" {
  type    = list(string)
  default = []
}

variable "withdrawal_slo_seconds" {
  type        = number
  description = "Alarm threshold for oldest unprocessed message age, a proxy for withdrawal latency. Agree with the DPO."
  default     = 300
}

variable "max_clock_skew_seconds" {
  type    = number
  default = 300
}

variable "extra_tags" {
  type    = map(string)
  default = {}
}

provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  tags = merge({
    Programme = "dpdpa-consent-manager-integration"
    ManagedBy = "terraform"
  }, var.extra_tags)
}

# ---------------- KMS ----------------
data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "EnableIamPolicies"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
  statement {
    sid       = "AllowEventsAndAlarmsToUseKeyForEncryptedTopics"
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com", "cloudwatch.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_kms_key" "data" {
  description             = "${var.name_prefix} data key (queues, tables, topics, secrets)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = local.tags
}

# Asymmetric key used only to seal processing receipts (tamper-evident evidence).
resource "aws_kms_key" "seal" {
  description              = "${var.name_prefix} receipt sealing key"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  deletion_window_in_days  = 30
  tags                     = local.tags
}

# ---------------- Secrets ----------------
resource "aws_secretsmanager_secret" "cm_keys" {
  name       = "${var.name_prefix}/cm-public-keys"
  kms_key_id = aws_kms_key.data.arn
  tags       = local.tags
}

# Secret VALUE is set out of band (JSON: {"keys": {"<kid>": "<PEM public key>"}}).
resource "aws_secretsmanager_secret" "cm_client" {
  name       = "${var.name_prefix}/cm-client-credentials"
  kms_key_id = aws_kms_key.data.arn
  tags       = local.tags
}

# ---------------- Queue and DLQ (FIFO) ----------------
resource "aws_sqs_queue" "dlq" {
  name                              = "${var.name_prefix}-events-dlq.fifo"
  fifo_queue                        = true
  kms_master_key_id                 = aws_kms_key.data.arn
  message_retention_seconds         = 1209600
  tags                              = local.tags
}

resource "aws_sqs_queue" "events" {
  name                       = "${var.name_prefix}-events.fifo"
  fifo_queue                 = true
  content_based_deduplication = false
  kms_master_key_id          = aws_kms_key.data.arn
  visibility_timeout_seconds = 180
  message_retention_seconds  = 345600
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq.arn
    maxReceiveCount     = 5
  })
  tags = local.tags
}

resource "aws_sqs_queue_redrive_allow_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.events.arn]
  })
}

# ---------------- State table ----------------
resource "aws_dynamodb_table" "state" {
  name         = "${var.name_prefix}-artefact-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "artefact_id"

  attribute {
    name = "artefact_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.data.arn
  }

  deletion_protection_enabled = true
  tags                        = local.tags
}

# ---------------- Event bus for downstream cessation ----------------
resource "aws_cloudwatch_event_bus" "consent" {
  name = "${var.name_prefix}-bus"
  tags = local.tags
}

resource "aws_cloudwatch_event_archive" "consent" {
  name             = "${var.name_prefix}-archive"
  event_source_arn = aws_cloudwatch_event_bus.consent.arn
  retention_days   = 365
}

resource "aws_sns_topic" "withdrawals" {
  name              = "${var.name_prefix}-withdrawals"
  kms_master_key_id = aws_kms_key.data.arn
  tags              = local.tags
}

resource "aws_cloudwatch_event_rule" "withdrawals" {
  name           = "${var.name_prefix}-withdrawals"
  event_bus_name = aws_cloudwatch_event_bus.consent.name
  event_pattern = jsonencode({
    source        = ["consent.integration"]
    "detail-type" = ["ConsentWithdrawn", "ConsentExpired"]
  })
}

resource "aws_cloudwatch_event_target" "withdrawals_sns" {
  rule           = aws_cloudwatch_event_rule.withdrawals.name
  event_bus_name = aws_cloudwatch_event_bus.consent.name
  arn            = aws_sns_topic.withdrawals.arn
}

data "aws_iam_policy_document" "withdrawals_topic" {
  statement {
    sid       = "AllowEventBridgePublish"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.withdrawals.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_sns_topic_policy" "withdrawals" {
  arn    = aws_sns_topic.withdrawals.arn
  policy = data.aws_iam_policy_document.withdrawals_topic.json
}

# ---------------- Lambda packaging ----------------
data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/src"
  output_path = "${path.module}/build/consent_webhook.zip"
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

# ---- receiver role ----
resource "aws_iam_role" "receiver" {
  name               = "${var.name_prefix}-receiver"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "receiver" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.cm_keys.arn]
  }
  statement {
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.events.arn]
  }
  statement {
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.data.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.receiver.arn}:*"]
  }
}

resource "aws_iam_role_policy" "receiver" {
  role   = aws_iam_role.receiver.id
  policy = data.aws_iam_policy_document.receiver.json
}

# ---- worker role ----
resource "aws_iam_role" "worker" {
  name               = "${var.name_prefix}-worker"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = local.tags
}

data "aws_iam_policy_document" "worker" {
  statement {
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes", "sqs:ChangeMessageVisibility"]
    resources = [aws_sqs_queue.events.arn]
  }
  statement {
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.state.arn]
  }
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [var.ledger_writer_function_arn]
  }
  statement {
    actions   = ["events:PutEvents"]
    resources = [aws_cloudwatch_event_bus.consent.arn]
  }
  statement {
    actions   = ["kms:Sign"]
    resources = [aws_kms_key.seal.arn]
  }
  statement {
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.data.arn]
  }
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.worker.arn}:*"]
  }
}

resource "aws_iam_role_policy" "worker" {
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker.json
}

# ---------------- Logs ----------------
resource "aws_cloudwatch_log_group" "receiver" {
  name              = "/aws/lambda/${var.name_prefix}-receiver"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.data.arn
  tags              = local.tags
}

resource "aws_cloudwatch_log_group" "worker" {
  name              = "/aws/lambda/${var.name_prefix}-worker"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.data.arn
  tags              = local.tags
}

# ---------------- Lambdas ----------------
resource "aws_lambda_function" "receiver" {
  function_name    = "${var.name_prefix}-receiver"
  role             = aws_iam_role.receiver.arn
  runtime          = "python3.12"
  handler          = "consent_webhook.receiver_handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 10
  memory_size      = 256
  layers           = var.cryptography_layer_arns

  environment {
    variables = {
      CM_PUBLIC_KEYS_SECRET_ID = aws_secretsmanager_secret.cm_keys.arn
      QUEUE_URL                = aws_sqs_queue.events.url
      DATA_FIDUCIARY_ID        = var.data_fiduciary_id
      MAX_CLOCK_SKEW_SECONDS   = tostring(var.max_clock_skew_seconds)
      KEY_CACHE_SECONDS        = "300"
    }
  }

  depends_on = [aws_cloudwatch_log_group.receiver]
  tags       = local.tags
}

resource "aws_lambda_function" "worker" {
  function_name    = "${var.name_prefix}-worker"
  role             = aws_iam_role.worker.arn
  runtime          = "python3.12"
  handler          = "consent_webhook.worker_handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  timeout          = 30
  memory_size      = 256
  layers           = var.cryptography_layer_arns

  environment {
    variables = {
      STATE_TABLE        = aws_dynamodb_table.state.name
      LEDGER_WRITER_ARN  = var.ledger_writer_function_arn
      EVENT_BUS_NAME     = aws_cloudwatch_event_bus.consent.name
      SEAL_KEY_ID        = aws_kms_key.seal.key_id
      DATA_FIDUCIARY_ID  = var.data_fiduciary_id
    }
  }

  depends_on = [aws_cloudwatch_log_group.worker]
  tags       = local.tags
}

resource "aws_lambda_event_source_mapping" "worker" {
  event_source_arn        = aws_sqs_queue.events.arn
  function_name           = aws_lambda_function.worker.arn
  batch_size              = 10
  function_response_types = ["ReportBatchItemFailures"]
}

# ---------------- API Gateway REST API (WAF-capable) ----------------
resource "aws_api_gateway_rest_api" "webhook" {
  name = "${var.name_prefix}-webhook"
  endpoint_configuration {
    types = ["REGIONAL"]
  }
  tags = local.tags
}

resource "aws_api_gateway_resource" "webhooks" {
  rest_api_id = aws_api_gateway_rest_api.webhook.id
  parent_id   = aws_api_gateway_rest_api.webhook.root_resource_id
  path_part   = "webhooks"
}

resource "aws_api_gateway_resource" "consent" {
  rest_api_id = aws_api_gateway_rest_api.webhook.id
  parent_id   = aws_api_gateway_resource.webhooks.id
  path_part   = "consent"
}

resource "aws_api_gateway_method" "post" {
  rest_api_id   = aws_api_gateway_rest_api.webhook.id
  resource_id   = aws_api_gateway_resource.consent.id
  http_method   = "POST"
  authorization = "NONE" # authenticity is established by signature verification in the receiver
}

resource "aws_api_gateway_integration" "post" {
  rest_api_id             = aws_api_gateway_rest_api.webhook.id
  resource_id             = aws_api_gateway_resource.consent.id
  http_method             = aws_api_gateway_method.post.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.receiver.invoke_arn
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowApiGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.receiver.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.webhook.execution_arn}/*/POST/webhooks/consent"
}

resource "aws_api_gateway_deployment" "webhook" {
  rest_api_id = aws_api_gateway_rest_api.webhook.id
  triggers = {
    redeploy = sha1(jsonencode([
      aws_api_gateway_resource.webhooks.id,
      aws_api_gateway_resource.consent.id,
      aws_api_gateway_method.post.id,
      aws_api_gateway_integration.post.id,
    ]))
  }
  lifecycle {
    create_before_destroy = true
  }
  depends_on = [aws_api_gateway_integration.post]
}

resource "aws_api_gateway_stage" "v1" {
  rest_api_id   = aws_api_gateway_rest_api.webhook.id
  deployment_id = aws_api_gateway_deployment.webhook.id
  stage_name    = "v1"
  tags          = local.tags
}

resource "aws_api_gateway_method_settings" "all" {
  rest_api_id = aws_api_gateway_rest_api.webhook.id
  stage_name  = aws_api_gateway_stage.v1.stage_name
  method_path = "*/*"
  settings {
    metrics_enabled        = true
    throttling_burst_limit = 100
    throttling_rate_limit  = 50
  }
}

# ---------------- WAF ----------------
resource "aws_wafv2_ip_set" "cm" {
  count              = length(var.cm_source_cidrs) > 0 ? 1 : 0
  name               = "${var.name_prefix}-cm-sources"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = var.cm_source_cidrs
  tags               = local.tags
}

resource "aws_wafv2_web_acl" "webhook" {
  name  = "${var.name_prefix}-webhook-acl"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  dynamic "rule" {
    for_each = length(var.cm_source_cidrs) > 0 ? [1] : []
    content {
      name     = "block-non-cm-sources"
      priority = 1
      action {
        block {}
      }
      statement {
        not_statement {
          statement {
            ip_set_reference_statement {
              arn = aws_wafv2_ip_set.cm[0].arn
            }
          }
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "block-non-cm-sources"
        sampled_requests_enabled   = true
      }
    }
  }

  rule {
    name     = "rate-limit"
    priority = 10
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = var.rate_limit_per_5min
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "known-bad-inputs"
    priority = 20
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "known-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.name_prefix}-webhook-acl"
    sampled_requests_enabled   = true
  }

  tags = local.tags
}

resource "aws_wafv2_web_acl_association" "webhook" {
  resource_arn = aws_api_gateway_stage.v1.arn
  web_acl_arn  = aws_wafv2_web_acl.webhook.arn
}

# ---------------- Alarms ----------------
resource "aws_sns_topic" "alarms" {
  name              = "${var.name_prefix}-alarms"
  kms_master_key_id = aws_kms_key.data.arn
  tags              = local.tags
}

resource "aws_sns_topic_subscription" "alarm_email" {
  for_each  = toset(var.alarm_emails)
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_metric_alarm" "dlq_not_empty" {
  alarm_name          = "${var.name_prefix}-dlq-not-empty"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq.name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  tags                = local.tags
}

resource "aws_cloudwatch_metric_alarm" "oldest_message_age" {
  alarm_name          = "${var.name_prefix}-oldest-message-age"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = aws_sqs_queue.events.name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 3
  threshold           = var.withdrawal_slo_seconds
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  tags                = local.tags
}

resource "aws_cloudwatch_metric_alarm" "api_5xx" {
  alarm_name          = "${var.name_prefix}-api-5xx"
  namespace           = "AWS/ApiGateway"
  metric_name         = "5XXError"
  dimensions = {
    ApiName = aws_api_gateway_rest_api.webhook.name
    Stage   = aws_api_gateway_stage.v1.stage_name
  }
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 3
  threshold           = 5
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  tags                = local.tags
}

resource "aws_cloudwatch_log_metric_filter" "signature_failures" {
  name           = "${var.name_prefix}-signature-failures"
  log_group_name = aws_cloudwatch_log_group.receiver.name
  pattern        = "\"SIGNATURE_VERIFICATION_FAILED\""
  metric_transformation {
    name      = "SignatureFailures"
    namespace = "ConsentIntegration"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "signature_failures" {
  alarm_name          = "${var.name_prefix}-signature-failures"
  namespace           = "ConsentIntegration"
  metric_name         = "SignatureFailures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 10
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
  tags                = local.tags
}

# ---------------- Outputs ----------------
output "webhook_url"       { value = "${aws_api_gateway_stage.v1.invoke_url}/webhooks/consent" }
output "cm_keys_secret_id" { value = aws_secretsmanager_secret.cm_keys.id }
output "queue_url"         { value = aws_sqs_queue.events.url }
output "queue_arn"         { value = aws_sqs_queue.events.arn }
output "dlq_url"           { value = aws_sqs_queue.dlq.url }
output "dlq_arn"           { value = aws_sqs_queue.dlq.arn }
output "state_table"       { value = aws_dynamodb_table.state.name }
output "event_bus_arn"     { value = aws_cloudwatch_event_bus.consent.arn }
output "archive_arn"       { value = aws_cloudwatch_event_archive.consent.arn }
output "withdrawals_topic_arn" { value = aws_sns_topic.withdrawals.arn }
