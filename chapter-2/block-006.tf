locals {
  enforced = length(var.enforced_resource_types) > 0

  tag_policy = {
    tags = {
      dp_role = merge(
        {
          tag_key   = { "@@assign" = "dp_role" }
          tag_value = { "@@assign" = var.allowed_roles }
        },
        local.enforced ? { enforced_for = { "@@assign" = var.enforced_resource_types } } : {}
      )
      dp_data_class = merge(
        {
          tag_key   = { "@@assign" = "dp_data_class" }
          tag_value = { "@@assign" = var.allowed_data_classes }
        },
        local.enforced ? { enforced_for = { "@@assign" = var.enforced_resource_types } } : {}
      )
      dp_principal = merge(
        {
          tag_key   = { "@@assign" = "dp_principal" }
          tag_value = { "@@assign" = var.allowed_principals }
        },
        local.enforced ? { enforced_for = { "@@assign" = var.enforced_resource_types } } : {}
      )
      dp_purpose = {
        tag_key = { "@@assign" = "dp_purpose" }
      }
      dp_owner = {
        tag_key = { "@@assign" = "dp_owner" }
      }
      dp_activity = {
        tag_key = { "@@assign" = "dp_activity" }
      }
    }
  }

  scp_document = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RequireDpRoleTagOnCreate"
        Effect = "Deny"
        Action = [
          "ec2:RunInstances",
          "rds:CreateDBInstance",
        ]
        Resource = [
          "arn:aws:ec2:*:*:instance/*",
          "arn:aws:rds:*:*:db:*",
        ]
        Condition = {
          Null = {
            "aws:RequestTag/dp_role" = "true"
          }
          ArnNotLike = {
            "aws:PrincipalArn" = ["arn:aws:iam::*:role/${var.breakglass_role_name}"]
          }
        }
      }
    ]
  }
}

# ---------- Organizations: tag policy ----------------------------------------
resource "aws_organizations_policy" "tag_policy" {
  count = var.create_org_policies ? 1 : 0

  name        = "${var.name_prefix}-role-tag-policy"
  description = "Standard dp_* tags for DPDPA role, purpose and data-class mapping"
  type        = "TAG_POLICY"
  content     = jsonencode(local.tag_policy)
}

resource "aws_organizations_policy_attachment" "tag_policy" {
  count = var.create_org_policies && var.policy_target_id != "" ? 1 : 0

  policy_id = aws_organizations_policy.tag_policy[0].id
  target_id = var.policy_target_id
}

# ---------- Organizations: optional SCP --------------------------------------
resource "aws_organizations_policy" "require_tags_scp" {
  count = var.create_org_policies && var.enable_scp ? 1 : 0

  name        = "${var.name_prefix}-require-dp-role-tag"
  description = "Deny creation of selected resources without a dp_role request tag"
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(local.scp_document)
}

resource "aws_organizations_policy_attachment" "require_tags_scp" {
  count = var.create_org_policies && var.enable_scp && var.policy_target_id != "" ? 1 : 0

  policy_id = aws_organizations_policy.require_tags_scp[0].id
  target_id = var.policy_target_id
}

# ---------- AWS Config: continuous tag check ---------------------------------
resource "aws_config_config_rule" "required_dp_tags" {
  count = var.create_config_rule ? 1 : 0

  name        = "${var.name_prefix}-required-dp-tags"
  description = "Flags resources missing DPDPA role, purpose, data-class or owner tags"

  source {
    owner             = "AWS"
    source_identifier = "REQUIRED_TAGS"
  }

  input_parameters = jsonencode({
    for idx, key in var.required_tag_keys : "tag${idx + 1}Key" => key
  })

  scope {
    compliance_resource_types = var.config_resource_types
  }
}
