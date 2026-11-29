# Key material is marked sensitive, so `tofu apply` / `tofu output` never print
# it. scripts/write-aws-env.sh reads these and writes them into .env silently.

output "collector_user" {
  value = aws_iam_user.collector.name
}

output "honeytoken_user" {
  value = aws_iam_user.honeytoken.name
}

output "collector_access_key_id" {
  value     = aws_iam_access_key.collector.id
  sensitive = true
}

output "collector_secret_access_key" {
  value     = aws_iam_access_key.collector.secret
  sensitive = true
}

output "honeytoken_access_key_id" {
  value     = aws_iam_access_key.honeytoken.id
  sensitive = true
}

output "honeytoken_secret_access_key" {
  value     = aws_iam_access_key.honeytoken.secret
  sensitive = true
}

output "trail_enabled" {
  value = var.enable_trail
}
