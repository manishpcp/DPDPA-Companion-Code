data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  common_tags = merge(
    {
      Program   = "dpdpa-compliance"
      Component = "data-discovery"
      ManagedBy = "terraform"
    },
    var.tags
  )

  # Pattern-only identifiers. Macie cannot run checksum validation (e.g. Verhoeff for Aadhaar);
  # treat matches as "probable" and tune keywords / ignore_words after the first runs.
  custom_data_identifiers = {
    aadhaar_like = {
      description = "12-digit Aadhaar-like number (first digit 2-9) near Aadhaar keywords. Pattern only."
      regex       = "\\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\\b"
      keywords    = ["aadhaar", "aadhar", "uidai", "uid"]
      distance    = 50
    }
    pan = {
      description = "PAN structure: AAAPA9999A (4th letter is holder type)."
      regex       = "\\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\\b"
      keywords    = ["pan", "permanent account number", "income-tax"]
      distance    = 50
    }
    in_mobile = {
      description = "Indian mobile number (optional +91/91 prefix, first digit 6-9). High false-positive risk."
      regex       = "\\b(\\+?91[ -]?)?[6-9][0-9]{9}\\b"
      keywords    = ["phone", "mobile", "msisdn", "contact", "whatsapp"]
      distance    = 30
    }
    voter_id = {
      description = "Voter ID (EPIC) structure: three letters and seven digits. Format varies; verify."
      regex       = "\\b[A-Z]{3}[0-9]{7}\\b"
      keywords    = ["epic", "voter", "election card"]
      distance    = 40
    }
    upi_vpa = {
      description = "UPI virtual payment address near UPI keywords."
      regex       = "\\b[a-zA-Z0-9._-]{2,64}@[a-zA-Z]{2,32}\\b"
      keywords    = ["upi", "vpa", "payment address"]
      distance    = 30
    }
  }
}

# ---------------------------------------------------------------------------
# KMS key and results bucket for Macie classification result exports
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "results_kms" {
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
    sid       = "AllowMacieToEncryptExports"
    effect    = "Allow"
    actions   = ["kms:GenerateDataKey", "kms:Encrypt"]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["macie.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values = [
        "arn:${local.partition}:macie2:${var.aws_region}:${local.account_id}:export-configuration:*",
        "arn:${local.partition}:macie2:${var.aws_region}:${local.account_id}:classification-job/*",
      ]
    }
  }
}

resource "aws_kms_key" "results" {
  description             = "${var.name_prefix} Macie classification results"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.results_kms.json
  tags                    = local.common_tags
}

resource "aws_kms_alias" "results" {
  name          = "alias/${var.name_prefix}-macie-results"
  target_key_id = aws_kms_key.results.key_id
}

resource "aws_s3_bucket" "results" {
  bucket        = var.results_bucket_name
  force_destroy = false
  tags          = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "results" {
  bucket                  = aws_s3_bucket.results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "results" {
  bucket = aws_s3_bucket.results.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "results" {
  bucket = aws_s3_bucket.results.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.results.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "results" {
  bucket = aws_s3_bucket.results.id

  rule {
    id     = "expire-results"
    status = "Enabled"

    filter {}

    expiration {
      days = var.results_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

data "aws_iam_policy_document" "results_bucket" {
  statement {
    sid       = "AllowMacieGetBucketLocation"
    effect    = "Allow"
    actions   = ["s3:GetBucketLocation"]
    resources = [aws_s3_bucket.results.arn]

    principals {
      type        = "Service"
      identifiers = ["macie.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values = [
        "arn:${local.partition}:macie2:${var.aws_region}:${local.account_id}:export-configuration:*",
        "arn:${local.partition}:macie2:${var.aws_region}:${local.account_id}:classification-job/*",
      ]
    }
  }

  statement {
    sid       = "AllowMaciePutObject"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.results.arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["macie.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values = [
        "arn:${local.partition}:macie2:${var.aws_region}:${local.account_id}:export-configuration:*",
        "arn:${local.partition}:macie2:${var.aws_region}:${local.account_id}:classification-job/*",
      ]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.results.arn, "${aws_s3_bucket.results.arn}/*"]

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

resource "aws_s3_bucket_policy" "results" {
  bucket     = aws_s3_bucket.results.id
  policy     = data.aws_iam_policy_document.results_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.results]
}

# ---------------------------------------------------------------------------
# Macie account, custom data identifiers, export configuration, job
# ---------------------------------------------------------------------------
resource "aws_macie2_account" "this" {
  count                        = var.manage_macie_account ? 1 : 0
  finding_publishing_frequency = var.finding_publishing_frequency
  status                       = "ENABLED"
}

resource "aws_macie2_custom_data_identifier" "this" {
  for_each = local.custom_data_identifiers

  name                   = "${var.name_prefix}-${each.key}"
  description            = each.value.description
  regex                  = each.value.regex
  keywords               = each.value.keywords
  maximum_match_distance = each.value.distance
  tags                   = local.common_tags

  depends_on = [aws_macie2_account.this]
}

resource "aws_macie2_classification_export_configuration" "this" {
  s3_destination {
    bucket_name = aws_s3_bucket.results.bucket
    key_prefix  = "macie-results/"
    kms_key_arn = aws_kms_key.results.arn
  }

  depends_on = [
    aws_macie2_account.this,
    aws_s3_bucket_policy.results,
    aws_kms_key.results,
  ]
}

resource "aws_macie2_classification_job" "this" {
  count = length(var.target_bucket_names) > 0 ? 1 : 0

  name                       = "${var.name_prefix}-discovery"
  job_type                   = var.job_type
  sampling_percentage        = var.sampling_percentage
  custom_data_identifier_ids = [for k, v in aws_macie2_custom_data_identifier.this : v.id]
  tags                       = local.common_tags

  dynamic "schedule_frequency" {
    for_each = var.job_type == "SCHEDULED" ? [1] : []

    content {
      weekly_schedule = var.weekly_schedule_day
    }
  }

  s3_job_definition {
    bucket_definitions {
      account_id = local.account_id
      buckets    = var.target_bucket_names
    }
  }

  depends_on = [
    aws_macie2_account.this,
    aws_macie2_custom_data_identifier.this,
  ]
}

# ---------------------------------------------------------------------------
# Optional: route classification findings to an existing SNS topic
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "macie_findings" {
  count       = var.notification_topic_arn != "" ? 1 : 0
  name        = "${var.name_prefix}-macie-classification-findings"
  description = "Macie classification findings for DPDPA discovery triage"
  tags        = local.common_tags

  event_pattern = jsonencode({
    source        = ["aws.macie"]
    "detail-type" = ["Macie Finding"]
    detail = {
      category = ["CLASSIFICATION"]
    }
  })
}

resource "aws_cloudwatch_event_target" "macie_findings_sns" {
  count     = var.notification_topic_arn != "" ? 1 : 0
  rule      = aws_cloudwatch_event_rule.macie_findings[0].name
  target_id = "notify-owners"
  arn       = var.notification_topic_arn
}
