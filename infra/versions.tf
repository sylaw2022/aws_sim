terraform {
  required_version = ">= 1.9.0" # `check` blocks need >= 1.5; 1.9 for `removed`/import ergonomics

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Backend is intentionally partial. CI runs `init -backend=false` for the
  # static tier (no credentials needed); the plan tier passes -backend-config.
  backend "s3" {}
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}
