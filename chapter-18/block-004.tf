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
  description = "Home Region for the management account API calls."
  type        = string
  default     = "ap-south-1"
}

variable "approved_regions" {
  description = "Regions in which workloads holding personal data may operate."
  type        = list(string)
  default     = ["ap-south-1", "ap-south-2"]
}

variable "target_ids" {
  description = "Organizational unit IDs, account IDs or the root ID to attach the SCPs to."
  type        = list(string)
}

variable "platform_role_name" {
  description = "Name (not ARN) of the pipeline role allowed to set up replication."
  type        = string
  default     = "dpdpa-platform-pipeline"
}

variable "break_glass_role_name" {
  description = "Name of the audited break-glass role exempt from the region deny."
  type        = string
  default     = "dpdpa-break-glass"
}

variable "global_service_actions" {
  description = "Actions of global services exempt from the region deny. Review before use."
  type        = list(string)
  default = [
    "account:*",
    "budgets:*",
    "ce:*",
    "cur:*",
    "health:*",
    "iam:*",
    "organizations:*",
    "route53:*",
    "route53domains:*",
    "sts:*",
    "support:*",
    "trustedadvisor:*"
  ]
}

provider "aws" {
  region = var.aws_region
}

locals {
  platform_role_arn_pattern    = "arn:aws:iam::*:role/${var.platform_role_name}"
  break_glass_role_arn_pattern = "arn:aws:iam::*:role/${var.break_glass_role_name}"

  # SCP 1: deny any API call whose target Region is outside the approved list.
  region_deny_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyOutsideApprovedRegions"
        Effect    = "Deny"
        NotAction = var.global_service_actions
        Resource  = "*"
        Condition = {
          StringNotEquals = {
            "aws:RequestedRegion" = var.approved_regions
          }
          ArnNotLike = {
            "aws:PrincipalArn" = [local.break_glass_role_arn_pattern]
          }
        }
      }
    ]
  }

  # SCP 2: replication-style actions are initiated in the SOURCE Region, so the
  # region deny above does not catch them. Restrict who can set them up, and
  # constrain the destination where a condition key exists.
  outbound_replication_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "DenyReplicationSetupExceptPlatformRole"
        Effect = "Deny"
        Action = [
          "s3:PutReplicationConfiguration",
          "dynamodb:CreateTableReplica",
          "dynamodb:CreateGlobalTable",
          "ecr:PutReplicationConfiguration",
          "rds:CreateGlobalCluster"
        ]
        Resource = "*"
        Condition = {
          ArnNotLike = {
            "aws:PrincipalArn" = [local.platform_role_arn_pattern]
          }
        }
      },
      {
        Sid      = "DenyMultiRegionKeyReplicasOutsideApproved"
        Effect   = "Deny"
        Action   = ["kms:ReplicateKey"]
        Resource = "*"
        Condition = {
          StringNotEquals = {
            "kms:ReplicaRegion" = var.approved_regions
          }
        }
      },
      {
        Sid      = "DenySecretReplicaOutsideApproved"
        Effect   = "Deny"
        Action   = ["secretsmanager:ReplicateSecretToRegions", "secretsmanager:CreateSecret", "secretsmanager:UpdateSecret"]
        Resource = "*"
        Condition = {
          "ForAnyValue:StringNotEquals" = {
            "secretsmanager:AddReplicaRegions" = var.approved_regions
          }
        }
      }
    ]
  }
}

resource "aws_organizations_policy" "region_deny" {
  name        = "dpdpa-region-deny"
  description = "Deny API calls outside approved Indian Regions (DPDPA residency guardrail)."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(local.region_deny_policy)
}

resource "aws_organizations_policy" "outbound_replication" {
  name        = "dpdpa-outbound-replication-guard"
  description = "Restrict who may configure replication and constrain replica Regions."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(local.outbound_replication_policy)
}

resource "aws_organizations_policy_attachment" "region_deny" {
  for_each  = toset(var.target_ids)
  policy_id = aws_organizations_policy.region_deny.id
  target_id = each.value
}

resource "aws_organizations_policy_attachment" "outbound_replication" {
  for_each  = toset(var.target_ids)
  policy_id = aws_organizations_policy.outbound_replication.id
  target_id = each.value
}

output "region_deny_policy_id" {
  value = aws_organizations_policy.region_deny.id
}

output "outbound_replication_policy_id" {
  value = aws_organizations_policy.outbound_replication.id
}
