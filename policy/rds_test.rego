package main

import rego.v1

db_plan(after, env) := {
	"variables": {"environment": {"value": env}},
	"resource_changes": [{
		"address": "aws_db_instance.postgres",
		"type": "aws_db_instance",
		"change": {"actions": ["create"], "after": after, "after_unknown": {}},
	}],
}

compliant_db := {
	"storage_encrypted": true,
	"kms_key_id": "arn:aws:kms:ap-southeast-1:111122223333:key/abc",
	"publicly_accessible": false,
	"backup_retention_period": 7,
	"skip_final_snapshot": false,
	"multi_az": true,
	"deletion_protection": true,
	"iam_database_authentication_enabled": true,
}

test_compliant_db_produces_no_denials if {
	count(deny) == 0 with input as db_plan(compliant_db, "prod")
}

test_unencrypted_is_denied if {
	d := object.union(compliant_db, {"storage_encrypted": false})
	has_substring(deny, "storage_encrypted must be true") with input as db_plan(d, "prod")
}

# Encrypted under the AWS-managed key still fails: it cannot carry a key policy
# and cannot be revoked.
test_aws_managed_key_is_denied if {
	d := object.remove(compliant_db, {"kms_key_id"})
	has_substring(deny, "AWS-managed key") with input as db_plan(d, "prod")
}

test_public_is_denied if {
	d := object.union(compliant_db, {"publicly_accessible": true})
	has_substring(deny, "publicly_accessible must be false") with input as db_plan(d, "prod")
}

test_inline_password_is_denied if {
	d := object.union(compliant_db, {"password": "hunter2"})
	has_substring(deny, "Terraform state") with input as db_plan(d, "prod")
}

test_ci_may_skip_final_snapshot if {
	d := object.union(compliant_db, {
		"skip_final_snapshot": true,
		"backup_retention_period": 0,
		"multi_az": false,
		"deletion_protection": false,
	})
	count(deny) == 0 with input as db_plan(d, "ci")
}

test_durable_may_not_skip_final_snapshot if {
	d := object.union(compliant_db, {"skip_final_snapshot": true})
	has_substring(deny, "skip_final_snapshot must be false") with input as db_plan(d, "staging")
}

test_short_retention_is_denied_in_durable_env if {
	d := object.union(compliant_db, {"backup_retention_period": 1})
	has_substring(deny, "at least 7 days") with input as db_plan(d, "staging")
}

test_missing_deletion_protection_is_denied_in_prod_only if {
	d := object.union(compliant_db, {"deletion_protection": false})
	has_substring(deny, "deletion_protection is required") with input as db_plan(d, "prod")
	not has_substring(deny, "deletion_protection is required") with input as db_plan(d, "staging")
}

test_missing_iam_auth_is_denied if {
	d := object.union(compliant_db, {"iam_database_authentication_enabled": false})
	has_substring(deny, "IAM database authentication") with input as db_plan(d, "prod")
}
