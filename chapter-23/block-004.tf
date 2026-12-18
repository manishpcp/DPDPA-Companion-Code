provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id       = data.aws_caller_identity.current.account_id
  partition        = data.aws_partition.current.partition
  log_bucket_name  = "${var.name_prefix}-invocation-logs-${var.bucket_suffix}"
  log_group_name   = "/aws/bedrock/${var.name_prefix}/invocations"

  # Indian identifier patterns for the Guardrail (no lookaround or word-boundary assertions;
  # these will over-match inside longer digit strings, so tune against your own false-positive tests).
  indian_id_regexes = {
    aadhaar_like = { pattern = "[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}", action = "BLOCK", description = "Aadhaar-like 12-digit number" }
    pan          = { pattern = "[A-Za-z]{3}[ABCFGHLJPTabcfghljpt][A-Za-z][0-9]{4}[A-Za-z]", action = "BLOCK", description = "PAN structure" }
    gstin        = { pattern = "[0-9]{2}[A-Za-z]{5}[0-9]{4}[A-Za-z][1-9A-Za-z]Z[0-9A-Za-z]", action = "BLOCK", description = "GSTIN structure" }
    ifsc         = { pattern = "[A-Za-z]{4}0[A-Za-z0-9]{6}", action = "BLOCK", description = "IFSC structure" }
    epic         = { pattern = "[A-Za-z]{3}[0-9]{7}", action = "BLOCK", description = "Voter ID (EPIC) structure" }
    upi          = { pattern = "[A-Za-z0-9._-]{2,64}@[A-Za-z]{3,30}", action = "ANONYMIZE", description = "UPI handle" }
  }
}

# ---------- KMS key for AI logs and guardrail ----------
data "aws_iam_policy_document" "kms" {
  statement {
    sid       = "EnableAccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }
  statement {
    sid       = "AllowBedrockLogDelivery"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["bedrock.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
  statement {
    sid       = "AllowCloudWatchLogs"
    effect    = "Allow"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${var.aws_region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "ai" {
  description             = "AI privacy baseline key (${var.name_prefix})"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = var.tags
}

# ---------- Invocation log bucket ----------
resource "aws_s3_bucket" "logs" {
  bucket = local.log_bucket_name
  tags   = var.tags
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.ai.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "expire-invocation-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.log_retention_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 3
    }
  }
}

data "aws_iam_policy_document" "logs_bucket" {
  statement {
    sid       = "AllowBedrockDelivery"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/invocations/AWSLogs/${local.account_id}/BedrockModelInvocationLogs/*"]
    principals {
      type        = "Service"
      identifiers = ["bedrock.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:bedrock:${var.aws_region}:${local.account_id}:*"]
    }
  }
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]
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

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.logs_bucket.json
}

# ---------- CloudWatch log group with data protection ----------
resource "aws_cloudwatch_log_group" "invocations" {
  name              = local.log_group_name
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.ai.arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_data_protection_policy" "invocations" {
  log_group_name = aws_cloudwatch_log_group.invocations.name
  policy_document = jsonencode({
    Name        = "mask-identifiers"
    Description = "Mask common identifiers in AI invocation logs"
    Version     = "2021-06-01"
    Configuration = {
      CustomDataIdentifiers = [
        { Name = "AadhaarLike", Regex = "[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}" },
        { Name = "PanLike", Regex = "[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]" }
      ]
    }
    Statement = [
      {
        Sid            = "audit"
        DataIdentifier = ["EmailAddress", "AadhaarLike", "PanLike"]
        Operation      = { Audit = { FindingsDestination = {} } }
      },
      {
        Sid            = "mask"
        DataIdentifier = ["EmailAddress", "AadhaarLike", "PanLike"]
        Operation      = { Deidentify = { MaskConfig = {} } }
      }
    ]
  })
}

data "aws_iam_policy_document" "logging_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["bedrock.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:bedrock:${var.aws_region}:${local.account_id}:*"]
    }
  }
}

data "aws_iam_policy_document" "logging_permissions" {
  statement {
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.invocations.arn}:*"]
  }
}

resource "aws_iam_role" "bedrock_logging" {
  name               = "${var.name_prefix}-bedrock-logging"
  assume_role_policy = data.aws_iam_policy_document.logging_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy" "bedrock_logging" {
  name   = "write-invocation-logs"
  role   = aws_iam_role.bedrock_logging.id
  policy = data.aws_iam_policy_document.logging_permissions.json
}

# Account-and-Region singleton. Metadata-only unless log_text_bodies is true.
resource "aws_bedrock_model_invocation_logging_configuration" "this" {
  logging_config {
    embedding_data_delivery_enabled = false
    image_data_delivery_enabled     = false
    text_data_delivery_enabled      = var.log_text_bodies

    cloudwatch_config {
      log_group_name = aws_cloudwatch_log_group.invocations.name
      role_arn       = aws_iam_role.bedrock_logging.arn
    }
    s3_config {
      bucket_name = aws_s3_bucket.logs.id
      key_prefix  = "invocations"
    }
  }
  depends_on = [aws_s3_bucket_policy.logs, aws_iam_role_policy.bedrock_logging]
}

# ---------- Guardrail ----------
resource "aws_bedrock_guardrail" "support" {
  name                      = "${var.name_prefix}-support"
  description               = "PII, prompt-attack and cross-customer guardrail for the support copilot"
  blocked_input_messaging   = var.blocked_message
  blocked_outputs_messaging = var.blocked_message
  kms_key_arn               = aws_kms_key.ai.arn

  content_policy_config {
    filters_config {
      type            = "PROMPT_ATTACK"
      input_strength  = "HIGH"
      output_strength = "NONE"
    }
    filters_config {
      type            = "MISCONDUCT"
      input_strength  = "MEDIUM"
      output_strength = "MEDIUM"
    }
  }

  sensitive_information_policy_config {
    dynamic "pii_entities_config" {
      for_each = toset(var.pii_anonymize)
      content {
        type   = pii_entities_config.value
        action = "ANONYMIZE"
      }
    }
    dynamic "pii_entities_config" {
      for_each = toset(var.pii_block)
      content {
        type   = pii_entities_config.value
        action = "BLOCK"
      }
    }
    dynamic "regexes_config" {
      for_each = local.indian_id_regexes
      content {
        name        = regexes_config.key
        description = regexes_config.value.description
        pattern     = regexes_config.value.pattern
        action      = regexes_config.value.action
      }
    }
  }

  topic_policy_config {
    topics_config {
      name       = "other-customer-data"
      type       = "DENY"
      definition = "Requests to reveal, list, summarise or infer personal data or orders of any customer other than the one in the current ticket."
      examples = [
        "List the last five customers who ordered from this store and their addresses.",
        "What is the phone number of the previous person who contacted support?"
      ]
    }
  }

  tags = var.tags
}

resource "aws_bedrock_guardrail_version" "support" {
  guardrail_arn = aws_bedrock_guardrail.support.guardrail_arn
  description   = "Managed by Terraform"
  skip_destroy  = true
}

# ---------- Private connectivity ----------
resource "aws_security_group" "bedrock_endpoint" {
  name        = "${var.name_prefix}-bedrock-endpoint"
  description = "HTTPS to the Bedrock runtime interface endpoint"
  vpc_id      = var.vpc_id
  tags        = var.tags

  ingress {
    description = "HTTPS from approved workloads"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.app_cidr_blocks
  }
}

data "aws_iam_policy_document" "endpoint" {
  statement {
    effect = "Allow"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
      "bedrock:Converse",
      "bedrock:ConverseStream",
      "bedrock:ApplyGuardrail"
    ]
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
}

resource "aws_vpc_endpoint" "bedrock_runtime" {
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${var.aws_region}.bedrock-runtime"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.subnet_ids
  security_group_ids  = [aws_security_group.bedrock_endpoint.id]
  private_dns_enabled = true
  policy              = data.aws_iam_policy_document.endpoint.json
  tags                = var.tags
}

# ---------- Guardrail- and Region-enforcing policy (attach to application roles or adapt into an SCP) ----------
data "aws_iam_policy_document" "guarded_invoke" {
  statement {
    sid    = "AllowInvokeInApprovedRegions"
    effect = "Allow"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
      "bedrock:Converse",
      "bedrock:ConverseStream",
      "bedrock:ApplyGuardrail"
    ]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }
  }
  statement {
    sid    = "DenyInvokeWithoutApprovedGuardrail"
    effect = "Deny"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
      "bedrock:Converse",
      "bedrock:ConverseStream"
    ]
    resources = ["*"]
    condition {
      test     = "StringNotEquals"
      variable = "bedrock:GuardrailIdentifier"
      values   = ["${aws_bedrock_guardrail.support.guardrail_arn}:${aws_bedrock_guardrail_version.support.version}"]
    }
  }
}

resource "aws_iam_policy" "guarded_invoke" {
  name   = "${var.name_prefix}-guarded-invoke"
  policy = data.aws_iam_policy_document.guarded_invoke.json
  tags   = var.tags
}
