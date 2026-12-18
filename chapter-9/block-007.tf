data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "data_key" {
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

  dynamic "statement" {
    for_each = length(var.data_key_user_role_arns) > 0 ? [1] : []
    content {
      sid       = "KeyUsers"
      effect    = "Allow"
      actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
      resources = ["*"]
      principals {
        type        = "AWS"
        identifiers = var.data_key_user_role_arns
      }
    }
  }
}

resource "aws_kms_key" "data" {
  for_each                = toset(var.data_key_names)
  description             = "${var.name_prefix} ${each.value} key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.data_key.json
  tags                    = merge(local.common_tags, { KeyPurpose = each.value })
}

resource "aws_kms_alias" "data" {
  for_each      = toset(var.data_key_names)
  name          = "alias/${var.name_prefix}-${each.value}"
  target_key_id = aws_kms_key.data[each.value].key_id
}
