# Inputs. Defaults match this project; override with -var or a *.tfvars file
# (tfvars files are gitignored in case you put anything personal in them).

variable "region" {
  description = "Home region of the AWS project (IAM itself is global)."
  type        = string
  default     = "ap-southeast-2"
}

variable "aws_profile" {
  description = "Local AWS CLI profile with admin rights, used only to run OpenTofu."
  type        = string
  default     = "minisiem-admin"
}

variable "collector_user_name" {
  description = "IAM user the MiniSIEM cloud collector runs as (read-only CloudTrail)."
  type        = string
  default     = "minisiem-collector"
}

variable "honeytoken_user_name" {
  description = <<-EOT
    IAM user whose key is the honeytoken. AWS error messages reveal this name to
    whoever uses the key, so it should look like a real, boring service account,
    not "honeytoken".
  EOT
  type        = string
  default     = "svc-backup-sync"
}

variable "enable_trail" {
  description = "Also create a CloudTrail trail + S3 bucket. Not needed: event history (LookupEvents) is free."
  type        = bool
  default     = false
}
