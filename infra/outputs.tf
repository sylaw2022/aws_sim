output "kms_key_arns" {
  description = "Resolved CMK ARNs, whether created here or reused by alias."
  value = {
    rds     = local.kms_rds_arn
    secrets = local.kms_secrets_arn
    logs    = local.kms_logs_arn
  }
}

output "db_identifier" {
  description = "RDS instance identifier. Consumed by tests/verify-encryption.sh."
  value       = aws_db_instance.postgres.identifier
}

output "db_endpoint" {
  description = "RDS connection endpoint."
  value       = aws_db_instance.postgres.endpoint
}

output "db_master_secret_arn" {
  description = "Secrets Manager ARN holding the RDS-managed master password. The value itself is never exposed to Terraform."
  value       = try(aws_db_instance.postgres.master_user_secret[0].secret_arn, null)
}

output "vpc_id" {
  value = aws_vpc.main.id
}

output "app_security_group_id" {
  description = "Attach application workloads to this SG to reach the database."
  value       = aws_security_group.app.id
}
