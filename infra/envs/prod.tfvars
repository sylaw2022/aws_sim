project_name = "awssim"
environment  = "prod"
aws_region   = "ap-southeast-1"

create_kms_keys          = true
kms_deletion_window_days = 30

db_multi_az              = true
db_skip_final_snapshot   = false
db_backup_retention_days = 35
db_instance_class        = "db.t4g.medium"

# Populate with the real role ARNs before first apply. Left empty, the CMK
# policies contain only the root statement, so authorisation falls back
# entirely to IAM -- which policy/kms.rego flags as a failure.
kms_admin_role_arns = []
app_role_arns       = []
