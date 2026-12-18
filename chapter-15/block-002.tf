terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40"
    }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = var.tags
  }
}

############################ Variables ############################

variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "name_prefix" {
  type    = string
  default = "kk-gov"
}

variable "lock_mode" {
  type    = string
  default = "GOVERNANCE" # COMPLIANCE is irreversible for the retention period
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.lock_mode)
    error_message = "lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "object_lock_days" {
  type    = number
  default = 2555 # illustrative; align with the Chapter 8 retention schedule
}

variable "bypass_role_arns" {
  type        = list(string)
  default     = []
  description = "Break-glass roles allowed to bypass GOVERNANCE retention."
}

variable "create_permission_sets" {
  type    = bool
  default = false
}

variable "controltower_controls" {
  type = list(object({
    control_identifier = string
    target_identifier  = string
  }))
  default     = []
  description = "Control Tower controls to enable: control ARN and target OU ARN."
}

variable "tags" {
  type = map(string)
  default = {
    system = "dpdpa-governance"
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  partition = data.aws_partition.current.partition
  account   = data.aws_caller_identity.current.account_id

  tables = {
    register     = { hash = "policy_id", range = "version" }
    attestations = { hash = "user_id", range = "policy_key" }
    training     = { hash = "user_id", range = "course_id" }
    requirements = { hash = "role_group", range = "" }
  }

  bypass_values = length(var.bypass_role_arns) > 0 ? var.bypass_role_arns : ["arn:${local.partition}:iam::${local.account}:root"]
}

############################ Keys ############################

resource "aws_kms_key" "gov" {
  description             = "${var.name_prefix} governance key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "gov" {
  name          = "alias/${var.name_prefix}"
  target_key_id = aws_kms_key.gov.key_id
}

############################ Immutable repository ############################

resource "aws_s3_bucket" "repo" {
  bucket_prefix       = "${var.name_prefix}-repo-"
  object_lock_enabled = true
  force_destroy       = false
}

resource "aws_s3_bucket_versioning" "repo" {
  bucket = aws_s3_bucket.repo.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "repo" {
  bucket = aws_s3_bucket.repo.id
  rule {
    default_retention {
      mode = var.lock_mode
      days = var.object_lock_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.repo]
}

resource "aws_s3_bucket_public_access_block" "repo" {
  bucket                  = aws_s3_bucket.repo.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "repo" {
  bucket = aws_s3_bucket.repo.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.gov.arn
    }
    bucket_key_enabled = true
  }
}

data "aws_iam_policy_document" "repo" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.repo.arn, "${aws_s3_bucket.repo.arn}/*"]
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

  statement {
    sid       = "DenyRetentionBypassExceptBreakGlass"
    effect    = "Deny"
    actions   = ["s3:BypassGovernanceRetention"]
    resources = ["${aws_s3_bucket.repo.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnNotEquals"
      variable = "aws:PrincipalArn"
      values   = local.bypass_values
    }
  }
}

resource "aws_s3_bucket_policy" "repo" {
  bucket     = aws_s3_bucket.repo.id
  policy     = data.aws_iam_policy_document.repo.json
  depends_on = [aws_s3_bucket_public_access_block.repo]
}

############################ Registers ############################

resource "aws_dynamodb_table" "t" {
  for_each     = local.tables
  name         = "${var.name_prefix}-${each.key}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = each.value.hash
  range_key    = each.value.range != "" ? each.value.range : null

  attribute {
    name = each.value.hash
    type = "S"
  }

  dynamic "attribute" {
    for_each = each.value.range != "" ? [each.value.range] : []
    content {
      name = attribute.value
      type = "S"
    }
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.gov.arn
  }
}

############################ Approval automation ############################

data "aws_iam_policy_document" "automation_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ssm.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "automation" {
  statement {
    actions   = ["dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.t["register"].arn]
  }
  statement {
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [aws_kms_key.gov.arn]
  }
}

resource "aws_iam_role" "approval" {
  name               = "${var.name_prefix}-approval-automation"
  assume_role_policy = data.aws_iam_policy_document.automation_assume.json
}

resource "aws_iam_role_policy" "approval" {
  name   = "register-update"
  role   = aws_iam_role.approval.id
  policy = data.aws_iam_policy_document.automation.json
}

resource "aws_ssm_document" "approve_policy" {
  name            = "${var.name_prefix}-ApprovePolicyVersion"
  document_type   = "Automation"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "0.3"
    description   = "Record approval and effective date of a policy version."
    assumeRole    = "{{ AutomationAssumeRole }}"
    parameters = {
      AutomationAssumeRole = { type = "String", description = "Role the automation assumes." }
      PolicyId             = { type = "String", description = "Policy identifier." }
      Version              = { type = "String", description = "Policy version." }
      Approver             = { type = "String", description = "Approver identity." }
      EffectiveDate        = { type = "String", description = "ISO date the version takes effect." }
    }
    mainSteps = [
      {
        name   = "RecordApproval"
        action = "aws:executeAwsApi"
        inputs = {
          Service   = "dynamodb"
          Api       = "UpdateItem"
          TableName = aws_dynamodb_table.t["register"].name
          Key = {
            policy_id = { S = "{{ PolicyId }}" }
            version   = { S = "{{ Version }}" }
          }
          UpdateExpression         = "SET #s = :s, approver = :a, effective_date = :e"
          ExpressionAttributeNames = { "#s" = "status" }
          ExpressionAttributeValues = {
            ":s" = { S = "published" }
            ":a" = { S = "{{ Approver }}" }
            ":e" = { S = "{{ EffectiveDate }}" }
          }
        }
      }
    ]
  })
}

############################ Role-based access (IAM Identity Center) ############################

data "aws_ssoadmin_instances" "this" {
  count = var.create_permission_sets ? 1 : 0
}

locals {
  sso_instance_arn = var.create_permission_sets ? tolist(data.aws_ssoadmin_instances.this[0].arns)[0] : ""
}

data "aws_iam_policy_document" "publisher" {
  statement {
    sid       = "WritePolicies"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:ListBucket"]
    resources = [aws_s3_bucket.repo.arn, "${aws_s3_bucket.repo.arn}/policies/*"]
  }
  statement {
    sid       = "StartApproval"
    actions   = ["ssm:StartAutomationExecution", "ssm:GetAutomationExecution"]
    resources = ["*"]
  }
  statement {
    sid       = "PassApprovalRole"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.approval.arn]
  }
  statement {
    sid       = "UseKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.gov.arn]
  }
}

data "aws_iam_policy_document" "auditor" {
  statement {
    sid       = "ReadRepository"
    actions   = ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention", "s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketObjectLockConfiguration"]
    resources = [aws_s3_bucket.repo.arn, "${aws_s3_bucket.repo.arn}/*"]
  }
  statement {
    sid       = "ReadRegisters"
    actions   = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:DescribeTable"]
    resources = [for t in aws_dynamodb_table.t : t.arn]
  }
  statement {
    sid       = "ReadKey"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [aws_kms_key.gov.arn]
  }
}

resource "aws_ssoadmin_permission_set" "publisher" {
  count            = var.create_permission_sets ? 1 : 0
  name             = "PolicyPublisher"
  description      = "Publish policy versions and start the approval automation."
  instance_arn     = local.sso_instance_arn
  session_duration = "PT4H"
}

resource "aws_ssoadmin_permission_set_inline_policy" "publisher" {
  count              = var.create_permission_sets ? 1 : 0
  instance_arn       = local.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.publisher[0].arn
  inline_policy      = data.aws_iam_policy_document.publisher.json
}

resource "aws_ssoadmin_permission_set" "auditor" {
  count            = var.create_permission_sets ? 1 : 0
  name             = "PrivacyAuditorReadOnly"
  description      = "Read-only access to governance repository and registers."
  instance_arn     = local.sso_instance_arn
  session_duration = "PT4H"
}

resource "aws_ssoadmin_permission_set_inline_policy" "auditor" {
  count              = var.create_permission_sets ? 1 : 0
  instance_arn       = local.sso_instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.auditor[0].arn
  inline_policy      = data.aws_iam_policy_document.auditor.json
}

############################ Preventive guardrails (optional) ############################

resource "aws_controltower_control" "guardrail" {
  for_each           = { for c in var.controltower_controls : c.control_identifier => c }
  control_identifier = each.value.control_identifier
  target_identifier  = each.value.target_identifier
}

############################ Outputs ############################

output "repo_bucket" {
  value = aws_s3_bucket.repo.bucket
}
output "policy_table" {
  value = aws_dynamodb_table.t["register"].name
}
output "attestation_table" {
  value = aws_dynamodb_table.t["attestations"].name
}
output "training_table" {
  value = aws_dynamodb_table.t["training"].name
}
output "requirements_table" {
  value = aws_dynamodb_table.t["requirements"].name
}
output "approval_document" {
  value = aws_ssm_document.approve_policy.name
}
output "approval_role_arn" {
  value = aws_iam_role.approval.arn
}
