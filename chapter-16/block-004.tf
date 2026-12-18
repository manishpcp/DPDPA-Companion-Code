terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }
}

variable "aws_region" {
  type        = string
  description = "Primary region. Mumbai by default; use ap-south-2 (Hyderabad) for a secondary deployment."
  default     = "ap-south-1"
}

variable "name_prefix" {
  type        = string
  description = "Prefix for resource names."
  default     = "kk-sdf"
}

variable "notification_emails" {
  type        = list(string)
  description = "Addresses subscribed to DPIA approval and re-assessment notifications."
  default     = []
}

variable "evidence_lock_days" {
  type        = number
  description = "Default Object Lock governance retention (days) for evidence objects."
  default     = 365
}

variable "cloudtrail_lake_retention_days" {
  type        = number
  description = "CloudTrail Lake retention in days. Align with your audit look-back; check current limits."
  default     = 2557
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
  tags = merge(
    {
      Programme = "dpdpa-sdf-readiness"
      ManagedBy = "terraform"
      DataClass = "compliance-evidence"
    },
    var.extra_tags
  )
}

# ---------- Encryption ----------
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
}

resource "aws_kms_key" "compliance" {
  description             = "${var.name_prefix} key for DPIA register, evidence and notifications"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
  tags                    = local.tags
}

resource "aws_kms_alias" "compliance" {
  name          = "alias/${var.name_prefix}-compliance"
  target_key_id = aws_kms_key.compliance.key_id
}

# ---------- DPIA register ----------
resource "aws_dynamodb_table" "dpia" {
  name                        = "${var.name_prefix}-dpia-register"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "dpia_id"
  range_key                   = "sk"
  deletion_protection_enabled = true

  attribute {
    name = "dpia_id"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  attribute {
    name = "status"
    type = "S"
  }
  attribute {
    name = "next_review_date"
    type = "S"
  }

  global_secondary_index {
    name            = "status-index"
    hash_key        = "status"
    range_key       = "next_review_date"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.compliance.arn
  }

  tags = local.tags
}

# ---------- Model inventory ----------
resource "aws_dynamodb_table" "models" {
  name                        = "${var.name_prefix}-model-inventory"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "model_id"
  range_key                   = "version"
  deletion_protection_enabled = true

  attribute {
    name = "model_id"
    type = "S"
  }
  attribute {
    name = "version"
    type = "S"
  }
  attribute {
    name = "risk_tier"
    type = "S"
  }

  global_secondary_index {
    name            = "risk-index"
    hash_key        = "risk_tier"
    range_key       = "model_id"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.compliance.arn
  }

  tags = local.tags
}

# ---------- Evidence bucket (versioned, encrypted, Object Lock) ----------
resource "aws_s3_bucket" "evidence" {
  bucket              = "${var.name_prefix}-evidence-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  object_lock_enabled = true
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
      kms_master_key_id = aws_kms_key.compliance.arn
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
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.evidence_lock_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.evidence]
}

# ---------- Notifications ----------
resource "aws_sns_topic" "dpia_events" {
  name              = "${var.name_prefix}-dpia-events"
  kms_master_key_id = aws_kms_key.compliance.arn
  tags              = local.tags
}

resource "aws_sns_topic_subscription" "email" {
  for_each  = toset(var.notification_emails)
  topic_arn = aws_sns_topic.dpia_events.arn
  protocol  = "email"
  endpoint  = each.value
}

# ---------- IAM: separate author and approver policies ----------
data "aws_iam_policy_document" "author" {
  statement {
    sid       = "RegisterWriteAsAuthor"
    actions   = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:TransactWriteItems"]
    resources = [aws_dynamodb_table.dpia.arn, "${aws_dynamodb_table.dpia.arn}/index/*", aws_dynamodb_table.models.arn, "${aws_dynamodb_table.models.arn}/index/*"]
  }
  statement {
    sid       = "EvidenceUpload"
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/dpia/*"]
  }
  statement {
    sid       = "UseKey"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.compliance.arn]
  }
  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.dpia_events.arn]
  }
  statement {
    sid       = "WhoAmI"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "approver" {
  statement {
    sid       = "RegisterApprove"
    actions   = ["dynamodb:UpdateItem", "dynamodb:GetItem", "dynamodb:Query", "dynamodb:TransactWriteItems", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.dpia.arn, "${aws_dynamodb_table.dpia.arn}/index/*"]
  }
  statement {
    sid       = "ReadEvidence"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/dpia/*"]
  }
  statement {
    sid       = "UseKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.compliance.arn]
  }
  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.dpia_events.arn]
  }
  statement {
    sid       = "WhoAmI"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "author" {
  name   = "${var.name_prefix}-dpia-author"
  policy = data.aws_iam_policy_document.author.json
  tags   = local.tags
}

resource "aws_iam_policy" "approver" {
  name   = "${var.name_prefix}-dpia-approver"
  policy = data.aws_iam_policy_document.approver.json
  tags   = local.tags
}

# ---------- Config rules (assumes a Config recorder is already running) ----------
resource "aws_config_config_rule" "ddb_pitr" {
  name = "${var.name_prefix}-dynamodb-pitr-enabled"
  source {
    owner             = "AWS"
    source_identifier = "DYNAMODB_PITR_ENABLED"
  }
  tags = local.tags
}

resource "aws_config_config_rule" "s3_versioning" {
  name = "${var.name_prefix}-s3-versioning-enabled"
  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_VERSIONING_ENABLED"
  }
  tags = local.tags
}

resource "aws_config_config_rule" "cloudtrail_enabled" {
  name = "${var.name_prefix}-cloudtrail-enabled"
  source {
    owner             = "AWS"
    source_identifier = "CLOUD_TRAIL_ENABLED"
  }
  tags = local.tags
}

# ---------- CloudTrail Lake ----------
resource "aws_cloudtrail_event_data_store" "lake" {
  name                           = "${var.name_prefix}-lake"
  retention_period               = var.cloudtrail_lake_retention_days
  multi_region_enabled           = true
  termination_protection_enabled = true

  advanced_event_selector {
    name = "Management events"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  tags = local.tags
}

# ---------- Bedrock Guardrail for DPIA drafting assistants ----------
# Attribute names vary slightly by provider version; check the resource docs for your pinned version.
resource "aws_bedrock_guardrail" "dpia_assistant" {
  name                      = "${var.name_prefix}-dpia-assistant"
  description               = "Blocks personal data and Indian government identifiers in DPIA drafting prompts and outputs."
  blocked_input_messaging   = "This input appears to contain personal data. Remove it and retry using system names and aggregates only."
  blocked_outputs_messaging = "The response was blocked because it appeared to contain personal data."

  sensitive_information_policy_config {
    pii_entities_config {
      type   = "PHONE"
      action = "BLOCK"
    }
    pii_entities_config {
      type   = "EMAIL"
      action = "BLOCK"
    }
    regexes_config {
      name        = "aadhaar-like"
      description = "12-digit Aadhaar-like numbers"
      pattern     = "\\b[2-9][0-9]{3}\\s?[0-9]{4}\\s?[0-9]{4}\\b"
      action      = "BLOCK"
    }
    regexes_config {
      name        = "pan-like"
      description = "PAN-like identifiers"
      pattern     = "\\b[A-Z]{5}[0-9]{4}[A-Z]\\b"
      action      = "BLOCK"
    }
  }

  tags = local.tags
}

# ---------- Outputs ----------
output "dpia_table"          { value = aws_dynamodb_table.dpia.name }
output "model_table"         { value = aws_dynamodb_table.models.name }
output "evidence_bucket"     { value = aws_s3_bucket.evidence.bucket }
output "notify_topic_arn"    { value = aws_sns_topic.dpia_events.arn }
output "author_policy_arn"   { value = aws_iam_policy.author.arn }
output "approver_policy_arn" { value = aws_iam_policy.approver.arn }
output "event_data_store_arn" { value = aws_cloudtrail_event_data_store.lake.arn }
output "guardrail_id"        { value = aws_bedrock_guardrail.dpia_assistant.guardrail_id }
