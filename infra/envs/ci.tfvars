# Ephemeral CI environment.
#
# Every relaxation below is deliberate and is REJECTED for prod by the
# precondition in rds.tf and by policy/rds.rego.

project_name = "awssim"
environment  = "ci"
aws_region   = "ap-southeast-1"

# Do NOT create CMKs here. A KMS key cannot be deleted immediately -- the
# minimum pending-deletion window is 7 days -- so a per-PR environment that
# creates its own keys strands one key per run, each billing $1/month until the
# window elapses. Reuse a long-lived key provisioned once, out of band.
create_kms_keys = false
existing_kms_key_aliases = {
  rds     = "awssim-shared-ci-rds"
  secrets = "awssim-shared-ci-secrets"
  logs    = "awssim-shared-ci-logs"
}

# Teardown must be unattended and repeatable.
db_skip_final_snapshot   = true
db_backup_retention_days = 0
db_multi_az              = false
db_instance_class        = "db.t4g.micro"
