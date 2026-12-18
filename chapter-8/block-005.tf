data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  common_tags = merge(
    {
      Program   = "dpdpa-compliance"
      Component = "retention-controls"
      ManagedBy = "terraform"
      Region    = var.aws_region
    },
    var.tags
  )
}

# ---------------------------------------------------------------------------
# S3 lifecycle: expiry by prefix, noncurrent versions, multipart clean-up, delete markers
# ---------------------------------------------------------------------------
resource "aws_s3_bucket_lifecycle_configuration" "retention" {
  for_each = var.s3_lifecycle
  bucket   = each.value.bucket_name

  dynamic "rule" {
    for_each = each.value.rules

    content {
      id     = rule.value.id
      status = "Enabled"

      filter {
        prefix = rule.value.prefix
      }

      expiration {
        days = rule.value.expiration_days
      }

      dynamic "noncurrent_version_expiration" {
        for_each = rule.value.noncurrent_expiration_days == null ? [] : [rule.value.noncurrent_expiration_days]

        content {
          noncurrent_days = noncurrent_version_expiration.value
        }
      }

      abort_incomplete_multipart_upload {
        days_after_initiation = rule.value.abort_multipart_days
      }
    }
  }

  rule {
    id     = "cleanup-expired-delete-markers"
    status = "Enabled"

    filter {}

    expiration {
      expired_object_delete_marker = true
    }
  }
}

# ---------------------------------------------------------------------------
# DynamoDB tables with TTL. Streams are KEYS_ONLY so no personal data is copied into the stream.
# ---------------------------------------------------------------------------
resource "aws_dynamodb_table" "ttl" {
  for_each = var.dynamodb_ttl_tables

  name         = "${var.name_prefix}-${each.key}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = each.value.hash_key
  range_key    = each.value.range_key

  dynamic "attribute" {
    for_each = [for k in [each.value.hash_key, each.value.range_key] : k if k != null]

    content {
      name = attribute.value
      type = "S"
    }
  }

  ttl {
    attribute_name = each.value.ttl_attribute
    enabled        = true
  }

  point_in_time_recovery {
    enabled = each.value.pitr_enabled
  }

  server_side_encryption {
    enabled = true
  }

  stream_enabled   = true
  stream_view_type = "KEYS_ONLY"

  tags = local.common_tags
}

# ---------------------------------------------------------------------------
# AWS Backup: vault with maximum-retention lock, plan, tag selection
# Vault lock without changeable_for_days is Governance-style (removable by privileged principals).
# ---------------------------------------------------------------------------
resource "aws_backup_vault" "this" {
  name        = "${var.name_prefix}-retention-vault"
  kms_key_arn = var.backup_vault_kms_key_arn
  tags        = local.common_tags
}

resource "aws_backup_vault_lock_configuration" "this" {
  backup_vault_name   = aws_backup_vault.this.name
  min_retention_days  = var.backup_vault_min_retention_days
  max_retention_days  = var.backup_vault_max_retention_days

  lifecycle {
    precondition {
      condition     = var.backup_retention_days <= var.backup_vault_max_retention_days
      error_message = "backup_retention_days must not exceed backup_vault_max_retention_days."
    }
  }
}

data "aws_iam_policy_document" "backup_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["backup.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "backup" {
  count              = var.create_plan ? 1 : 0
  name               = "${var.name_prefix}-backup-service-role"
  assume_role_policy = data.aws_iam_policy_document.backup_assume.json
  tags               = local.common_tags
}

resource "aws_iam_role_policy_attachment" "backup" {
  count      = var.create_plan ? 1 : 0
  role       = aws_iam_role.backup[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
}

resource "aws_iam_role_policy_attachment" "restore" {
  count      = var.create_plan ? 1 : 0
  role       = aws_iam_role.backup[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForRestores"
}

resource "aws_backup_plan" "this" {
  count = var.create_plan ? 1 : 0
  name  = "${var.name_prefix}-operational-backups"

  rule {
    rule_name         = "daily-operational"
    target_vault_name = aws_backup_vault.this.name
    schedule          = var.backup_schedule
    start_window      = 60
    completion_window = 180

    lifecycle {
      delete_after = var.backup_retention_days
    }

    dynamic "copy_action" {
      for_each = var.dr_vault_arn == "" ? [] : [var.dr_vault_arn]

      content {
        destination_vault_arn = copy_action.value

        lifecycle {
          delete_after = var.backup_retention_days
        }
      }
    }
  }

  tags = local.common_tags

  depends_on = [aws_backup_vault_lock_configuration.this]
}

resource "aws_backup_selection" "tagged" {
  count        = var.create_plan ? 1 : 0
  name         = "${var.name_prefix}-tagged-resources"
  plan_id      = aws_backup_plan.this[0].id
  iam_role_arn = aws_iam_role.backup[0].arn

  selection_tag {
    type  = "STRINGEQUALS"
    key   = var.backup_selection_tag_key
    value = var.backup_selection_tag_value
  }
}

# ---------------------------------------------------------------------------
# Cohort keys for crypto-shredding, with a guardrail on who can disable or schedule deletion
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "cohort_key" {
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

  dynamic "statement" {
    for_each = var.erasure_admin_role_arn == "" ? [] : [var.erasure_admin_role_arn]

    content {
      sid       = "OnlyErasureAdminMayDisableOrScheduleDeletion"
      effect    = "Deny"
      actions   = ["kms:DisableKey", "kms:ScheduleKeyDeletion"]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = ["*"]
      }

      condition {
        test     = "StringNotEquals"
        variable = "aws:PrincipalArn"
        values   = [statement.value]
      }
    }
  }
}

resource "aws_kms_key" "cohort" {
  for_each = var.crypto_shred_cohorts

  description             = "${var.name_prefix} crypto-shredding key for cohort ${each.key}"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.cohort_key.json
  tags                    = merge(local.common_tags, { Cohort = each.key })

  lifecycle {
    precondition {
      condition     = var.erasure_admin_role_arn != ""
      error_message = "Set erasure_admin_role_arn when crypto_shred_cohorts is not empty."
    }
  }
}

resource "aws_kms_alias" "cohort" {
  for_each = var.crypto_shred_cohorts

  name          = "alias/${var.name_prefix}-cohort-${each.key}"
  target_key_id = aws_kms_key.cohort[each.key].key_id
}
