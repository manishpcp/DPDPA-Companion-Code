data "aws_caller_identity" "current" {}

locals {
  register    = yamldecode(file(var.register_file))
  obligations = { for o in local.register.obligations : o.id => o }
  domains     = distinct([for o in local.register.obligations : o.domain])

  # Obligations that name an AWS Config managed rule become automated controls
  # and conformance-pack rules. All others become manual (procedural) controls.
  config_rules = {
    for id, o in local.obligations : id => try(o.audit_manager.config_rule, null)
    if try(o.audit_manager.config_rule, null) != null
  }

  config_rule_ids = toset(values(local.config_rules))
}

resource "aws_auditmanager_account_registration" "this" {
  count = var.manage_registration ? 1 : 0

  deregister_on_destroy = false
}

resource "aws_auditmanager_control" "obligation" {
  for_each = local.obligations

  name        = "${each.key} ${each.value.title}"
  description = each.value.statement

  testing_information = "Source: ${each.value.source}. Owner: ${each.value.owner}. Review: ${each.value.review_frequency}. Evidence: ${join(", ", each.value.evidence_ids)}. Status: ${each.value.status}. Verify flag: ${each.value.verify}."

  action_plan_title        = "Remediate ${each.key}"
  action_plan_instructions = "Follow the runbook for ${join(", ", each.value.control_ids)}, collect evidence ${join(", ", each.value.evidence_ids)} and update the register status."

  # Automated: AWS Config managed rule as the data source.
  dynamic "control_mapping_sources" {
    for_each = try(each.value.audit_manager.config_rule, null) != null ? [each.value.audit_manager.config_rule] : []

    content {
      source_name          = "config-${lower(replace(control_mapping_sources.value, "_", "-"))}"
      source_set_up_option = "System_Controls_Mapping"
      source_type          = "AWS_Config"

      source_keyword {
        keyword_input_type = "SELECT_FROM_LIST"
        keyword_value      = control_mapping_sources.value
      }
    }
  }

  # Manual: procedural evidence uploaded through the API or console.
  dynamic "control_mapping_sources" {
    for_each = try(each.value.audit_manager.config_rule, null) == null ? [each.value.id] : []

    content {
      source_name          = "manual-${lower(control_mapping_sources.value)}"
      source_set_up_option = "Procedural_Controls_Mapping"
      source_type          = "MANUAL"
    }
  }

  tags = var.tags

  depends_on = [aws_auditmanager_account_registration.this]
}

resource "aws_auditmanager_framework" "register" {
  name            = var.framework_name
  description     = var.framework_description
  compliance_type = "DPDP Act 2023 and Rules 2025 (internal register)"

  dynamic "control_sets" {
    for_each = local.domains

    content {
      name = control_sets.value

      dynamic "controls" {
        for_each = [for id, o in local.obligations : id if o.domain == control_sets.value]

        content {
          id = aws_auditmanager_control.obligation[controls.value].id
        }
      }
    }
  }

  tags = var.tags
}

resource "aws_config_conformance_pack" "register" {
  count = var.deploy_conformance_pack && length(local.config_rule_ids) > 0 ? 1 : 0

  name = "${var.name_prefix}-dpdpa-register"

  template_body = yamlencode({
    Resources = {
      for rule in local.config_rule_ids :
      replace(rule, "_", "") => {
        Type = "AWS::Config::ConfigRule"
        Properties = {
          ConfigRuleName = "${var.name_prefix}-${lower(replace(rule, "_", "-"))}"
          Source = {
            Owner            = "AWS"
            SourceIdentifier = rule
          }
        }
      }
    }
  })
}

resource "aws_auditmanager_assessment" "register" {
  count = var.create_assessment ? 1 : 0

  name         = "${var.name_prefix}-dpdpa-register-assessment"
  description  = "Evidence collection against the internal DPDPA obligations register."
  framework_id = aws_auditmanager_framework.register.id

  roles {
    role_arn  = var.assessment_owner_role_arn
    role_type = "PROCESS_OWNER"
  }

  scope {
    dynamic "aws_accounts" {
      for_each = length(var.account_ids) > 0 ? var.account_ids : [data.aws_caller_identity.current.account_id]

      content {
        id = aws_accounts.value
      }
    }
  }

  assessment_reports_destination {
    destination      = "s3://${var.reports_bucket_name}"
    destination_type = "S3"
  }

  tags = var.tags

  lifecycle {
    precondition {
      condition     = var.assessment_owner_role_arn != "" && var.reports_bucket_name != ""
      error_message = "create_assessment requires assessment_owner_role_arn and reports_bucket_name."
    }
  }

  depends_on = [aws_auditmanager_account_registration.this]
}
