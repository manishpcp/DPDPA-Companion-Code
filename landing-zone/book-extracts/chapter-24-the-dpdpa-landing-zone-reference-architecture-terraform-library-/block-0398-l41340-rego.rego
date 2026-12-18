package dpdp.terraform

import rego.v1

# Use the same tag keys declared in the Chapter 2 tagging standard.
required_tags := {"data-classification", "owner", "environment", "dpdp-purpose"}

allowed_regions := {"ap-south-1", "ap-south-2"}

taggable_types := {
	"aws_s3_bucket",
	"aws_dynamodb_table",
	"aws_db_instance",
	"aws_rds_cluster",
	"aws_kms_key",
	"aws_lambda_function",
	"aws_sns_topic",
}

# Resources created or updated by this plan.
changed contains rc if {
	some rc in input.resource_changes
	some action in rc.change.actions
	action in {"create", "update"}
}

# Resources destroyed or replaced by this plan.
destroyed contains rc if {
	some rc in input.resource_changes
	"delete" in rc.change.actions
}

# --- Residency -----------------------------------------------------------------------------
deny contains msg if {
	some name in {"primary_region", "secondary_region"}
	region := input.variables[name].value
	not region in allowed_regions
	msg := sprintf("Variable %s=%s is outside the India regions %v", [name, region, allowed_regions])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_kms_key"
	rc.change.after.multi_region == true
	msg := sprintf("%s: multi-Region KMS keys are not allowed (India-only key policy)", [rc.address])
}

# --- Encryption and exposure -------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type == "aws_kms_key"
	not rc.change.after.enable_key_rotation
	msg := sprintf("%s: KMS key rotation must be enabled", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type in {"aws_db_instance", "aws_rds_cluster"}
	not rc.change.after.storage_encrypted
	msg := sprintf("%s: database storage must be encrypted", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_db_instance"
	rc.change.after.publicly_accessible == true
	msg := sprintf("%s: databases must not be publicly accessible", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_s3_bucket_public_access_block"
	some attr in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	rc.change.after[attr] == false
	msg := sprintf("%s: %s must be true", [rc.address, attr])
}

# --- Tagging (Chapter 2 standard) --------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type in taggable_types
	tags := object.get(rc.change.after, "tags_all", object.get(rc.change.after, "tags", {}))
	present := {k | some k, _ in tags}
	missing := required_tags - present
	count(missing) > 0
	msg := sprintf("%s: missing mandatory tags %v", [rc.address, sort(missing)])
}

# --- Evidence and logging must not be destroyed without a break-glass change -------------------------------------
protected_types := {
	"aws_cloudtrail",
	"aws_config_configuration_recorder",
	"aws_s3_bucket_object_lock_configuration",
	"aws_organizations_policy",
	"aws_kms_key",
}

deny contains msg if {
	some rc in destroyed
	rc.type in protected_types
	msg := sprintf("%s: destroying or replacing a protected control requires the break-glass change process", [rc.address])
}
