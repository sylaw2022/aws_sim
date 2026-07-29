package main

import rego.v1

deny contains msg if {
	some rc in changed("aws_db_instance")
	rc.change.after.storage_encrypted != true
	msg := sprintf("RDS %s: storage_encrypted must be true.", [rc.address])
}

# Encrypted-but-with-the-AWS-managed-key is the subtle failure. `aws/rds` cannot
# carry a key policy, cannot be rotated on your schedule, and cannot be revoked,
# so the encryption is real but you do not control it.
deny contains msg if {
	some rc in changed("aws_db_instance")
	rc.change.after.storage_encrypted == true
	not rc.change.after.kms_key_id
	not unknown(rc, "kms_key_id")
	msg := sprintf("RDS %s: encrypted with the AWS-managed key; a customer-managed key is required.", [rc.address])
}

deny contains msg if {
	some rc in changed("aws_db_instance")
	rc.change.after.publicly_accessible == true
	msg := sprintf("RDS %s: publicly_accessible must be false.", [rc.address])
}

# A plaintext password argument lands in Terraform state, which is readable by
# anyone with access to the state bucket.
deny contains msg if {
	some rc in changed("aws_db_instance")
	rc.change.after.password
	msg := sprintf("RDS %s: inline password puts the credential in Terraform state; use manage_master_user_password.", [rc.address])
}

deny contains msg if {
	is_durable
	some rc in changed("aws_db_instance")
	rc.change.after.backup_retention_period < 7
	msg := sprintf(
		"RDS %s: backup_retention_period is %d; durable environments require at least 7 days.",
		[rc.address, rc.change.after.backup_retention_period],
	)
}

deny contains msg if {
	is_durable
	some rc in changed("aws_db_instance")
	rc.change.after.skip_final_snapshot == true
	msg := sprintf("RDS %s: skip_final_snapshot must be false outside CI.", [rc.address])
}

deny contains msg if {
	is_durable
	some rc in changed("aws_db_instance")
	rc.change.after.multi_az != true
	msg := sprintf("RDS %s: multi_az is required outside CI.", [rc.address])
}

deny contains msg if {
	environment == "prod"
	some rc in changed("aws_db_instance")
	rc.change.after.deletion_protection != true
	msg := sprintf("RDS %s: deletion_protection is required in prod.", [rc.address])
}

deny contains msg if {
	some rc in changed("aws_db_instance")
	rc.change.after.iam_database_authentication_enabled != true
	msg := sprintf("RDS %s: IAM database authentication must be enabled.", [rc.address])
}

# Log groups hold query text and error detail; in a health or finance context
# that is regulated data at rest.
deny contains msg if {
	is_durable
	some rc in changed("aws_cloudwatch_log_group")
	not rc.change.after.kms_key_id
	not unknown(rc, "kms_key_id")
	msg := sprintf("Log group %s: must be encrypted with a customer-managed key.", [rc.address])
}
