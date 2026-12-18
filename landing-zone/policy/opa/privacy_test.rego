package dpdp.terraform_test

import data.dpdp.terraform
import rego.v1

good_tags := {"data-classification": "internal", "owner": "platform", "environment": "prod", "dpdp-purpose": "ops"}

test_untagged_bucket_denied if {
	plan := {"resource_changes": [{"address": "aws_s3_bucket.x", "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {"tags_all": {"owner": "x"}}}}]}
	count(terraform.deny) == 1 with input as plan
}

test_tagged_bucket_allowed if {
	plan := {"resource_changes": [{"address": "aws_s3_bucket.x", "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {"tags_all": good_tags}}}]}
	count(terraform.deny) == 0 with input as plan
}

test_non_india_region_denied if {
	plan := {"variables": {"primary_region": {"value": "us-east-1"}}, "resource_changes": []}
	count(terraform.deny) == 1 with input as plan
}

test_kms_rotation_required if {
	plan := {"resource_changes": [{"address": "aws_kms_key.k", "type": "aws_kms_key", "change": {"actions": ["create"], "after": {"enable_key_rotation": false, "multi_region": false, "tags_all": good_tags}}}]}
	count(terraform.deny) == 1 with input as plan
}

test_protected_destroy_denied if {
	plan := {"resource_changes": [{"address": "aws_cloudtrail.org", "type": "aws_cloudtrail", "change": {"actions": ["delete", "create"], "after": {}}}]}
	count(terraform.deny) == 1 with input as plan
}
