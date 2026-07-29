variable "project_name" {
  description = "Name prefix for all resources."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,24}$", var.project_name))
    error_message = "project_name must be lowercase alphanumeric/hyphen, 3-25 chars."
  }
}

variable "environment" {
  description = "Deployment environment. `ci` relaxes durability settings so the stack can be torn down cheaply; every other value is treated as durable."
  type        = string

  validation {
    condition     = contains(["ci", "dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: ci, dev, staging, prod."
  }
}

variable "aws_region" {
  description = "AWS region. Passed explicitly rather than read from a data source so `terraform plan` does not require an API call for it."
  type        = string
  default     = "ap-southeast-1"
}

# --- KMS -------------------------------------------------------------------

variable "kms_admin_role_arns" {
  description = <<-EOT
    IAM role ARNs permitted to ADMINISTER the CMKs (rotate, tag, schedule
    deletion). Deliberately disjoint from key *usage*: an administrator cannot
    Encrypt/Decrypt, and a user cannot delete the key. Separating these is what
    stops a single compromised role from both exfiltrating and destroying data.
  EOT
  type        = list(string)
  default     = []
}

variable "app_role_arns" {
  description = "IAM role ARNs permitted to USE the CMKs (Decrypt / GenerateDataKey). Typically the ECS task role."
  type        = list(string)
  default     = []
}

variable "kms_deletion_window_days" {
  description = <<-EOT
    Pending-deletion window for CMKs. AWS enforces a 7-30 day minimum -- a CMK
    can NEVER be destroyed immediately. This is why ephemeral CI environments
    must NOT create their own CMKs (see `create_kms_keys`): each run would
    strand a key that bills until the window elapses.
  EOT
  type        = number
  default     = 30

  validation {
    condition     = var.kms_deletion_window_days >= 7 && var.kms_deletion_window_days <= 30
    error_message = "AWS permits a KMS deletion window of 7-30 days only."
  }
}

variable "create_kms_keys" {
  description = <<-EOT
    Whether to CREATE the CMKs (true) or look up pre-existing long-lived keys
    by alias (false). Ephemeral CI environments set this false and reuse a
    shared test key, so that repeated apply/destroy cycles do not accumulate
    pending-deletion keys.
  EOT
  type        = bool
  default     = true
}

variable "existing_kms_key_aliases" {
  description = "Alias names (without the `alias/` prefix) of pre-existing CMKs to reuse when create_kms_keys is false. Keys: rds, secrets, logs."
  type        = map(string)
  default     = {}

  # Cross-variable validation (Terraform >= 1.9). Catches the reuse path being
  # selected without the aliases it depends on, at plan time rather than as a
  # confusing map-lookup error deep in kms.tf.
  validation {
    condition = var.create_kms_keys || alltrue([
      for k in ["rds", "secrets", "logs"] : can(var.existing_kms_key_aliases[k])
    ])
    error_message = "When create_kms_keys is false, existing_kms_key_aliases must define all of: rds, secrets, logs."
  }
}

# --- Data layer ------------------------------------------------------------

variable "db_name" {
  description = "Initial Postgres database name."
  type        = string
  default     = "appdb"
}

variable "db_username" {
  description = "Master username. The password is generated and held by Secrets Manager (manage_master_user_password), never by Terraform state."
  type        = string
  default     = "app_admin"
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_multi_az" {
  description = "Multi-AZ. Required for durable environments; disabled in CI because it roughly doubles apply time for no test value."
  type        = bool
  default     = true
}

variable "db_skip_final_snapshot" {
  description = <<-EOT
    Skip the final snapshot on destroy. MUST be false for durable
    environments. MUST be true for ephemeral CI -- otherwise `terraform
    destroy` demands a snapshot identifier, and a hardcoded identifier collides
    with the previous run's snapshot on the second execution.
  EOT
  type        = bool
  default     = false
}

variable "db_backup_retention_days" {
  description = "Automated backup retention in days. 0 disables backups (CI only)."
  type        = number
  default     = 7
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "availability_zones" {
  description = "AZs for the database subnets. Listed explicitly so plans are deterministic and do not depend on an aws_availability_zones lookup."
  type        = list(string)
  default     = ["ap-southeast-1a", "ap-southeast-1b"]

  validation {
    condition     = length(var.availability_zones) >= 2
    error_message = "RDS requires a subnet group spanning at least two AZs."
  }
}
