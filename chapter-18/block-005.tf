terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }
}

variable "primary_region" {
  type    = string
  default = "ap-south-1"
}

variable "dr_region" {
  type    = string
  default = "ap-south-2"
}

variable "approved_regions" {
  type    = list(string)
  default = ["ap-south-1", "ap-south-2"]
}

variable "bucket_prefix" {
  description = "Prefix for the bucket names; the account ID is appended automatically."
  type        = string
  default     = "kiranakart-payments"
}

provider "aws" {
  alias  = "primary"
  region = var.primary_region
}

provider "aws" {
  alias  = "dr"
  region = var.dr_region
}

data "aws_caller_identity" "current" {
  provider = aws.primary
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  src_name   = "${var.bucket_prefix}-${local.account_id}-${var.primary_region}"
  dst_name   = "${var.bucket_prefix}-${local.account_id}-${var.dr_region}"
  tags = {
    "data-class" = "payment-data"
    "residency"  = "india-only"
    "owner"      = "payments-platform"
  }
}

# Single-Region customer-managed keys. Multi-Region keys are deliberately disabled.
data "aws_iam_policy_document" "key_policy" {
  statement {
    sid       = "EnableAccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "src" {
  provider                = aws.primary
  description             = "Personal data at rest, primary Region"
  enable_key_rotation     = true
  multi_region            = false
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.key_policy.json
  tags                    = local.tags
}

resource "aws_kms_key" "dst" {
  provider                = aws.dr
  description             = "Personal data at rest, DR Region"
  enable_key_rotation     = true
  multi_region            = false
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.key_policy.json
  tags                    = local.tags
}

resource "aws_s3_bucket" "src" {
  provider = aws.primary
  bucket   = local.src_name
  tags     = local.tags
}

resource "aws_s3_bucket" "dst" {
  provider = aws.dr
  bucket   = local.dst_name
  tags     = local.tags
}

resource "aws_s3_bucket_versioning" "src" {
  provider = aws.primary
  bucket   = aws_s3_bucket.src.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "dst" {
  provider = aws.dr
  bucket   = aws_s3_bucket.dst.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "src" {
  provider = aws.primary
  bucket   = aws_s3_bucket.src.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.src.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "dst" {
  provider = aws.dr
  bucket   = aws_s3_bucket.dst.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.dst.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "src" {
  provider                = aws.primary
  bucket                  = aws_s3_bucket.src.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "dst" {
  provider                = aws.dr
  bucket                  = aws_s3_bucket.dst.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "replication_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "replication" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetReplicationConfiguration", "s3:ListBucket"]
    resources = [aws_s3_bucket.src.arn]
  }
  statement {
    effect = "Allow"
    actions = [
      "s3:GetObjectVersionForReplication",
      "s3:GetObjectVersionAcl",
      "s3:GetObjectVersionTagging"
    ]
    resources = ["${aws_s3_bucket.src.arn}/*"]
  }
  statement {
    effect    = "Allow"
    actions   = ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"]
    resources = ["${aws_s3_bucket.dst.arn}/*"]
  }
  statement {
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.src.arn]
    condition {
      test     = "StringLike"
      variable = "kms:ViaService"
      values   = ["s3.${var.primary_region}.amazonaws.com"]
    }
  }
  statement {
    effect    = "Allow"
    actions   = ["kms:Encrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.dst.arn]
    condition {
      test     = "StringLike"
      variable = "kms:ViaService"
      values   = ["s3.${var.dr_region}.amazonaws.com"]
    }
  }
}

# Run this module as the pipeline role named in the guardrails module
# (platform_role_name), because the SCP only lets that role call
# s3:PutReplicationConfiguration. The role below is the one the S3 service
# assumes to perform the replication itself.
resource "aws_iam_role" "replication" {
  provider           = aws.primary
  name               = "${var.bucket_prefix}-replication"
  assume_role_policy = data.aws_iam_policy_document.replication_assume.json
  tags               = local.tags
}

resource "aws_iam_role_policy" "replication" {
  provider = aws.primary
  name     = "${var.bucket_prefix}-replication"
  role     = aws_iam_role.replication.id
  policy   = data.aws_iam_policy_document.replication.json
}

resource "aws_s3_bucket_replication_configuration" "in_india_dr" {
  provider   = aws.primary
  depends_on = [aws_s3_bucket_versioning.src, aws_s3_bucket_versioning.dst]

  role   = aws_iam_role.replication.arn
  bucket = aws_s3_bucket.src.id

  rule {
    id     = "in-india-dr"
    status = "Enabled"

    filter {}

    delete_marker_replication {
      status = "Enabled"
    }

    source_selection_criteria {
      sse_kms_encrypted_objects {
        status = "Enabled"
      }
    }

    destination {
      bucket        = aws_s3_bucket.dst.arn
      storage_class = "STANDARD_IA"
      encryption_configuration {
        replica_kms_key_id = aws_kms_key.dst.arn
      }
    }
  }

  lifecycle {
    precondition {
      condition     = contains(var.approved_regions, var.dr_region) && contains(var.approved_regions, var.primary_region)
      error_message = "Primary and DR Regions must both be in approved_regions (Indian Regions only)."
    }
  }
}

output "source_bucket" {
  value = aws_s3_bucket.src.id
}

output "dr_bucket" {
  value = aws_s3_bucket.dst.id
}
