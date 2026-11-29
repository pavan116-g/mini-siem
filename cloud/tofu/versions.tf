# OpenTofu + AWS provider versions. The exact provider build is pinned in
# .terraform.lock.hcl (committed), so every machine gets the same one.
terraform {
  required_version = ">= 1.8"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0, < 7.0"
    }
  }
}

# Credentials come from your local AWS CLI profile (aws login), never from files here.
provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = {
      Project   = "MiniSIEM"
      ManagedBy = "OpenTofu"
    }
  }
}
