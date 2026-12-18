terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  # id => managed rule identifier, optional scope and parameters.
  config_rules = {
    "s3-public-access-prohibited" = { identifier = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED", types = ["AWS::S3::Bucket"], params = {} }
    "s3-sse-enabled"              = { identifier = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED", types = ["AWS::S3::Bucket"], params = {} }
    "s3-versioning-enabled"       = { identifier = "S3_BUCKET_VERSIONING_ENABLED", types = ["AWS::S3::Bucket"], params = {} }
    "rds-storage-encrypted"       = { identifier = "RDS_STORAGE_ENCRYPTED", types = ["AWS::RDS::DBInstance"], params = {} }
    "rds-not-public"              = { identifier = "RDS_INSTANCE_PUBLIC_ACCESS_CHECK", types = ["AWS::RDS::DBInstance"], params = {} }
    "ebs-encrypted"               = { identifier = "ENCRYPTED_VOLUMES", types = ["AWS::EC2::Volume"], params = {} }
    "dynamodb-kms"                = { identifier = "DYNAMODB_TABLE_ENCRYPTED_KMS", types = ["AWS::DynamoDB::Table"], params = {} }
    "kms-rotation"                = { identifier = "CMK_BACKING_KEY_ROTATION_ENABLED", types = ["AWS::KMS::Key"], params = {} }
    "log-group-encrypted"         = { identifier = "CLOUDWATCH_LOG_GROUP_ENCRYPTED", types = ["AWS::Logs::LogGroup"], params = {} }
    "log-retention"               = { identifier = "CW_LOGGROUP_RETENTION_PERIOD_CHECK", types = ["AWS::Logs::LogGroup"], params = { MinRetentionTime = tostring(var.min_log_retention) } }
    "cloudtrail-enabled"          = { identifier = "CLOUD_TRAIL_ENABLED", types = [], params = {} }
    "root-mfa"                    = { identifier = "ROOT_ACCOUNT_MFA_ENABLED", types = [], params = {} }
    "root-no-access-keys"         = { identifier = "IAM_ROOT_ACCESS_KEY_CHECK", types = [], params = {} }
    "required-tags" = {
      identifier = "REQUIRED_TAGS"
      types      = ["AWS::S3::Bucket", "AWS::DynamoDB::Table", "AWS::RDS::DBInstance", "AWS::EC2::Volume"]
      params     = { for idx, key in var.required_tag_keys : "tag${idx + 1}Key" => key }
    }
  }
}

# ---------- AWS Config recorder, delivering to the central archive ----------
data "aws_iam_policy_document" "config_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${var.name_prefix}-config-recorder"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = false
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name_prefix}-delivery"
  s3_bucket_name = var.logs_bucket_name
  s3_key_prefix  = "config"

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }

  depends_on = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

resource "aws_config_config_rule" "managed" {
  for_each = local.config_rules

  name             = "${var.name_prefix}-${each.key}"
  input_parameters = length(each.value.params) == 0 ? null : jsonencode(each.value.params)

  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }

  dynamic "scope" {
    for_each = length(each.value.types) == 0 ? [] : [1]

    content {
      compliance_resource_types = each.value.types
    }
  }

  depends_on = [aws_config_configuration_recorder_status.this]
}

# ---------- Account-level secure defaults ----------
resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

resource "aws_ebs_default_kms_key" "this" {
  count   = var.ebs_default_kms_key_arn == "" ? 0 : 1
  key_arn = var.ebs_default_kms_key_arn

  depends_on = [aws_ebs_encryption_by_default.this]
}

# ---------- Threat detection, sensitive-data discovery, posture ----------
resource "aws_guardduty_detector" "this" {
  count                        = var.enable_guardduty ? 1 : 0
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "s3" {
  count       = var.enable_guardduty ? 1 : 0
  detector_id = aws_guardduty_detector.this[0].id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_macie2_account" "this" {
  count                        = var.enable_macie ? 1 : 0
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  status                       = "ENABLED"
}

resource "aws_securityhub_account" "this" {
  count                     = var.enable_securityhub ? 1 : 0
  enable_default_standards  = false
  control_finding_generator = "SECURITY_CONTROL"
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count         = var.enable_securityhub ? 1 : 0
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${data.aws_region.current.region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  depends_on = [aws_securityhub_account.this]
}
