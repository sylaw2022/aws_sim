# ---------------------------------------------------------------------------
# Customer-managed keys.
#
# Three keys, not one. A single CMK shared across storage, secrets and logs
# means you cannot revoke one consumer without breaking the others, and a
# CloudTrail entry for that key tells you nothing about which subsystem used
# it. Separation here is what makes both revocation and audit tractable.
#
# Each key carries an EXPLICIT policy. This matters more than it looks: a CMK
# declared without a `policy` argument silently receives the AWS default
# policy, which grants the account root full access and thereby delegates
# authorisation entirely to IAM. Any principal in the account holding
# `kms:Decrypt` on `*` can then read the data. An explicit policy is the only
# place the key itself constrains who may use it.
# ---------------------------------------------------------------------------

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_root = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"

  # Administration: manage the key's lifecycle. Deliberately excludes every
  # cryptographic operation.
  key_admin_actions = [
    "kms:Create*",
    "kms:Describe*",
    "kms:Enable*",
    "kms:List*",
    "kms:Put*",
    "kms:Update*",
    "kms:Revoke*",
    "kms:Disable*",
    "kms:Get*",
    "kms:Delete*",
    "kms:TagResource",
    "kms:UntagResource",
    "kms:ScheduleKeyDeletion",
    "kms:CancelKeyDeletion",
  ]

  # Usage: perform crypto. Deliberately excludes every lifecycle operation, so
  # a compromised application role cannot schedule the key for deletion.
  key_user_actions = [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:ReEncrypt*",
    "kms:GenerateDataKey*",
    "kms:DescribeKey",
  ]

  have_admins = length(var.kms_admin_role_arns) > 0
  have_apps   = length(var.app_role_arns) > 0
}

# --- Policy documents ------------------------------------------------------

# Shared root statement. AWS requires the key policy to grant the account root
# `kms:*`, otherwise the key can become permanently unmanageable -- there is no
# out-of-band recovery path for an orphaned CMK. Removing this statement is a
# well-known way to brick a key, so it stays, and least privilege is enforced
# by the IAM side plus the ViaService conditions below.
data "aws_iam_policy_document" "kms_base" {
  # checkov:skip=CKV_AWS_111:KMS key policies are resource policies, not identity policies. AWS requires the root `kms:*` on `*` statement or the key becomes permanently unmanageable — there is no recovery path for an orphaned CMK.
  # checkov:skip=CKV_AWS_109:Same. Removing this statement is a documented way to brick a CMK.
  # checkov:skip=CKV_AWS_356:A key policy's Resource can only ever be `*` — it scopes to the key it is attached to. Least privilege here is carried by the ViaService conditions on the usage statements.
  statement {
    sid       = "EnableIAMUserPermissions"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [local.account_root]
    }
  }

  dynamic "statement" {
    for_each = local.have_admins ? [1] : []
    content {
      sid       = "AllowKeyAdministration"
      effect    = "Allow"
      actions   = local.key_admin_actions
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.kms_admin_role_arns
      }
    }
  }
}

# RDS key: usable only when the call is made *through* RDS. A principal that
# obtains kms:Decrypt on this key still cannot decrypt a snapshot it has
# downloaded elsewhere, because the ViaService condition will not be satisfied.
data "aws_iam_policy_document" "kms_rds" {
  source_policy_documents = [data.aws_iam_policy_document.kms_base.json]

  dynamic "statement" {
    for_each = local.have_apps ? [1] : []
    content {
      sid       = "AllowUseThroughRDS"
      effect    = "Allow"
      actions   = local.key_user_actions
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.app_role_arns
      }

      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values = [
          "rds.${var.aws_region}.amazonaws.com",
          "secretsmanager.${var.aws_region}.amazonaws.com", # master password rotation
        ]
      }
    }
  }

  # RDS creates grants on the caller's behalf when provisioning encrypted
  # storage. Scoped by GrantIsForAWSResource so it cannot be used to hand the
  # key to an arbitrary principal.
  dynamic "statement" {
    for_each = local.have_apps ? [1] : []
    content {
      sid       = "AllowServiceLinkedGrants"
      effect    = "Allow"
      actions   = ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"]
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.app_role_arns
      }

      condition {
        test     = "Bool"
        variable = "kms:GrantIsForAWSResource"
        values   = ["true"]
      }
    }
  }
}

# Secrets key: usable only through Secrets Manager.
data "aws_iam_policy_document" "kms_secrets" {
  source_policy_documents = [data.aws_iam_policy_document.kms_base.json]

  dynamic "statement" {
    for_each = local.have_apps ? [1] : []
    content {
      sid       = "AllowUseThroughSecretsManager"
      effect    = "Allow"
      actions   = local.key_user_actions
      resources = ["*"]

      principals {
        type        = "AWS"
        identifiers = var.app_role_arns
      }

      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${var.aws_region}.amazonaws.com"]
      }
    }
  }
}

# Logs key: CloudWatch Logs encrypts as a service principal, not as your role,
# so this key needs a service-principal statement the other two do not. The
# ArnLike condition confines it to log groups in this account -- without it,
# any log group in any account could be encrypted under this key.
data "aws_iam_policy_document" "kms_logs" {
  source_policy_documents = [data.aws_iam_policy_document.kms_base.json]

  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"
    actions = [
      "kms:Encrypt*",
      "kms:Decrypt*",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${data.aws_partition.current.partition}:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:*"]
    }
  }
}

# --- Keys ------------------------------------------------------------------

resource "aws_kms_key" "rds" {
  count = var.create_kms_keys ? 1 : 0

  description             = "${var.project_name}-${var.environment}: RDS storage encryption"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.kms_rds.json
}

resource "aws_kms_key" "secrets" {
  count = var.create_kms_keys ? 1 : 0

  description             = "${var.project_name}-${var.environment}: Secrets Manager encryption"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.kms_secrets.json
}

resource "aws_kms_key" "logs" {
  count = var.create_kms_keys ? 1 : 0

  description             = "${var.project_name}-${var.environment}: CloudWatch Logs encryption"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.kms_logs.json
}

resource "aws_kms_alias" "rds" {
  count         = var.create_kms_keys ? 1 : 0
  name          = "alias/${var.project_name}-${var.environment}-rds"
  target_key_id = aws_kms_key.rds[0].key_id
}

resource "aws_kms_alias" "secrets" {
  count         = var.create_kms_keys ? 1 : 0
  name          = "alias/${var.project_name}-${var.environment}-secrets"
  target_key_id = aws_kms_key.secrets[0].key_id
}

resource "aws_kms_alias" "logs" {
  count         = var.create_kms_keys ? 1 : 0
  name          = "alias/${var.project_name}-${var.environment}-logs"
  target_key_id = aws_kms_key.logs[0].key_id
}

# --- Reuse path (ephemeral environments) -----------------------------------

data "aws_kms_key" "rds" {
  count  = var.create_kms_keys ? 0 : 1
  key_id = "alias/${var.existing_kms_key_aliases["rds"]}"
}

data "aws_kms_key" "secrets" {
  count  = var.create_kms_keys ? 0 : 1
  key_id = "alias/${var.existing_kms_key_aliases["secrets"]}"
}

data "aws_kms_key" "logs" {
  count  = var.create_kms_keys ? 0 : 1
  key_id = "alias/${var.existing_kms_key_aliases["logs"]}"
}

locals {
  kms_rds_arn     = var.create_kms_keys ? aws_kms_key.rds[0].arn : data.aws_kms_key.rds[0].arn
  kms_secrets_arn = var.create_kms_keys ? aws_kms_key.secrets[0].arn : data.aws_kms_key.secrets[0].arn
  kms_logs_arn    = var.create_kms_keys ? aws_kms_key.logs[0].arn : data.aws_kms_key.logs[0].arn
}
