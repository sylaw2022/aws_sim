# Minimal private network. No internet gateway and no public subnets: the
# database tier has no route to the internet at all, which is a stronger
# guarantee than relying on security group rules alone.

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.project_name}-${var.environment}-vpc" }
}

resource "aws_subnet" "database" {
  for_each = { for idx, az in var.availability_zones : az => idx }

  vpc_id            = aws_vpc.main.id
  availability_zone = each.key
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, each.value)

  # Explicit: database subnets must never auto-assign public IPs.
  map_public_ip_on_launch = false

  tags = { Name = "${var.project_name}-${var.environment}-db-${each.key}" }
}

# AWS creates a default security group per VPC that allows unrestricted
# intra-group traffic. It cannot be deleted, so adopt it and strip every rule --
# otherwise anything accidentally launched without an explicit SG inherits it.
resource "aws_default_security_group" "main" {
  vpc_id = aws_vpc.main.id
  # No ingress or egress blocks: adopting the group with none declared removes
  # all rules.
}

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  # checkov:skip=CKV_AWS_338:Retention is 365 days for prod; shorter non-prod retention is deliberate.
  name              = "/aws/vpc/${var.project_name}-${var.environment}/flow-logs"
  retention_in_days = var.environment == "prod" ? 365 : 7
  kms_key_id        = local.kms_logs_arn
}

# Flow logs are the only record of who reached the database tier. Without them a
# post-incident question like "did anything connect from outside the app SG"
# has no answer.
resource "aws_flow_log" "main" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs.arn
}

resource "aws_db_subnet_group" "main" {
  name       = "${var.project_name}-${var.environment}-db-subnets"
  subnet_ids = [for s in aws_subnet.database : s.id]
}

resource "aws_security_group" "db" {
  name        = "${var.project_name}-${var.environment}-db-sg"
  description = "Postgres access from the application tier only"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project_name}-${var.environment}-db-sg" }
}

resource "aws_security_group" "app" {
  # checkov:skip=CKV2_AWS_5:Exported for consumers to attach to their own workloads; this module intentionally does not create the application tier.
  name        = "${var.project_name}-${var.environment}-app-sg"
  description = "Application tier"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${var.project_name}-${var.environment}-app-sg" }
}

# Rules as standalone resources rather than inline blocks: inline ingress/egress
# are authoritative and silently revert out-of-band changes, which makes drift
# detection in CI report churn that is not real.
resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  description                  = "Postgres from application tier"
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  referenced_security_group_id = aws_security_group.app.id
}

resource "aws_vpc_security_group_egress_rule" "db_none" {
  security_group_id = aws_security_group.db.id
  description       = "No egress required; pinned to loopback to satisfy the implicit deny explicitly"
  cidr_ipv4         = "127.0.0.1/32"
  ip_protocol       = "-1"
}
