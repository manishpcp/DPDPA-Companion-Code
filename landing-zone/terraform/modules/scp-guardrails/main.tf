terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

locals {
  # Global or us-east-1-homed services that must stay callable. Review each entry against your
  # residency position (for example CloudFront, Route 53, WAF) before accepting the exception.
  global_service_actions = [
    "account:*", "aws-portal:*", "budgets:*", "ce:*", "cloudfront:*", "cur:*",
    "ec2:DescribeRegions", "globalaccelerator:*", "health:*", "iam:*", "organizations:*",
    "pricing:*", "route53:*", "route53domains:*", "s3:GetAccountPublic*", "s3:ListAllMyBuckets",
    "s3:PutAccountPublic*", "shield:*", "sts:*", "support:*", "trustedadvisor:*", "waf:*", "wafv2:*",
  ]

  exempt = var.exempt_principal_arn_patterns
}

# 1. Residency: deny regional API calls outside the India regions.
resource "aws_organizations_policy" "region_lock" {
  name        = "${var.name_prefix}-deny-non-india-regions"
  description = "Deny regional actions outside India regions (DPDPA residency guardrail)."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyOutsideIndia"
      Effect    = "Deny"
      NotAction = local.global_service_actions
      Resource  = "*"
      Condition = {
        StringNotEquals = { "aws:RequestedRegion" = var.allowed_regions }
        ArnNotLike      = { "aws:PrincipalArn" = local.exempt }
      }
    }]
  })
}

# 2. Keep the evidence trail alive: protect logging and detective services.
resource "aws_organizations_policy" "protect_security_services" {
  name        = "${var.name_prefix}-protect-security-services"
  description = "Deny disabling CloudTrail, Config, GuardDuty, Security Hub, Macie."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyTamperingWithSecurityServices"
      Effect = "Deny"
      Action = [
        "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors", "cloudtrail:RemoveTags",
        "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
        "config:DeleteDeliveryChannel", "config:DeleteConfigRule",
        "guardduty:DeleteDetector", "guardduty:DisassociateFromMasterAccount",
        "guardduty:UpdateDetector", "guardduty:DeleteMembers",
        "securityhub:DisableSecurityHub", "securityhub:DisassociateFromMasterAccount",
        "macie2:DisableMacie", "macie2:DisassociateFromMasterAccount",
        "logs:DeleteLogGroup", "logs:PutRetentionPolicy",
      ]
      Resource = "*"
      Condition = {
        ArnNotLike = { "aws:PrincipalArn" = local.exempt }
      }
    }]
  })
}

# 3. Data protection floor: encryption, public access, KMS integrity, org membership, root user.
resource "aws_organizations_policy" "data_protection" {
  name        = "${var.name_prefix}-data-protection-floor"
  description = "Encryption and public-access floor; India-only KMS replication; no root user."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyUnencryptedRds"
        Effect    = "Deny"
        Action    = ["rds:CreateDBInstance", "rds:CreateDBCluster"]
        Resource  = "*"
        Condition = { Bool = { "rds:StorageEncrypted" = "false" } }
      },
      {
        Sid       = "DenyUnencryptedEbsVolumes"
        Effect    = "Deny"
        Action    = ["ec2:CreateVolume"]
        Resource  = "*"
        Condition = { Bool = { "ec2:Encrypted" = "false" } }
      },
      {
        Sid       = "DenyChangingPublicAccessBlocks"
        Effect    = "Deny"
        Action    = ["s3:PutAccountPublicAccessBlock", "s3:PutBucketPublicAccessBlock", "s3:DeleteBucketPublicAccessBlock"]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.exempt } }
      },
      {
        Sid       = "DenyKmsReplicationOutsideIndia"
        Effect    = "Deny"
        Action    = ["kms:ReplicateKey"]
        Resource  = "*"
        Condition = { StringNotEquals = { "kms:ReplicaRegion" = var.allowed_regions } }
      },
      {
        Sid       = "DenyDisablingKeyRotation"
        Effect    = "Deny"
        Action    = ["kms:DisableKeyRotation", "kms:ScheduleKeyDeletion"]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.exempt } }
      },
      {
        Sid      = "DenyLeavingOrganization"
        Effect   = "Deny"
        Action   = ["organizations:LeaveOrganization"]
        Resource = "*"
      },
      {
        Sid       = "DenyRootUser"
        Effect    = "Deny"
        Action    = "*"
        Resource  = "*"
        Condition = { StringLike = { "aws:PrincipalArn" = "arn:aws:iam::*:root" } }
      },
    ]
  })
}

# 4. Sandbox: block the common ways real data leaves a low-trust account.
resource "aws_organizations_policy" "sandbox_exfiltration" {
  name        = "${var.name_prefix}-sandbox-no-data-sharing"
  description = "Sandbox accounts must not share snapshots, images or resources outside the account."
  type        = "SERVICE_CONTROL_POLICY"

  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "DenyDataSharingPaths"
      Effect = "Deny"
      Action = [
        "ram:CreateResourceShare", "ram:AssociateResourceShare",
        "ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute",
        "rds:ModifyDBSnapshotAttribute", "rds:ModifyDBClusterSnapshotAttribute",
        "s3:PutBucketReplication", "s3:PutReplicationConfiguration",
      ]
      Resource = "*"
    }]
  })
}

resource "aws_organizations_policy_attachment" "region_lock" {
  for_each  = toset(var.baseline_target_ids)
  policy_id = aws_organizations_policy.region_lock.id
  target_id = each.value
}

resource "aws_organizations_policy_attachment" "protect_security_services" {
  for_each  = toset(var.baseline_target_ids)
  policy_id = aws_organizations_policy.protect_security_services.id
  target_id = each.value
}

resource "aws_organizations_policy_attachment" "data_protection" {
  for_each  = toset(var.baseline_target_ids)
  policy_id = aws_organizations_policy.data_protection.id
  target_id = each.value
}

resource "aws_organizations_policy_attachment" "sandbox_exfiltration" {
  for_each  = toset(var.sandbox_target_ids)
  policy_id = aws_organizations_policy.sandbox_exfiltration.id
  target_id = each.value
}
