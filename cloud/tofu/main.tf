data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# ---------------------------------------------------------------------------
# Collector identity: can call cloudtrail:LookupEvents and nothing else.
# LookupEvents has no resource-level permissions, so Resource must be "*".
# ---------------------------------------------------------------------------
resource "aws_iam_user" "collector" {
  name = var.collector_user_name
  tags = { Purpose = "MiniSIEM CloudTrail collector - read-only" }
}

resource "aws_iam_user_policy" "collector_lookup_only" {
  name = "cloudtrail-lookup-events-only"
  user = aws_iam_user.collector.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadCloudTrailEventHistory"
      Effect   = "Allow"
      Action   = ["cloudtrail:LookupEvents"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_access_key" "collector" {
  user = aws_iam_user.collector.name
}

# ---------------------------------------------------------------------------
# Honeytoken: a user with NO permissions and one access key. Nobody should ever
# use this key; any call with it (even a denied one) lands in CloudTrail with
# its key ID, and MiniSIEM rule C012 raises a critical alert.
# ---------------------------------------------------------------------------
resource "aws_iam_user" "honeytoken" {
  name = var.honeytoken_user_name
  # Deliberately no MiniSIEM-revealing tags: an attacker with other access
  # could read them. default_tags still mark it as managed by OpenTofu.
}

resource "aws_iam_access_key" "honeytoken" {
  user = aws_iam_user.honeytoken.name
}

# ---------------------------------------------------------------------------
# Optional (enable_trail = true): a trail delivering to a private S3 bucket.
# Off by default; S3 storage would be the only thing here that can cost money.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "trail" {
  count         = var.enable_trail ? 1 : 0
  bucket_prefix = "minisiem-trail-"
  force_destroy = true # so `tofu destroy` can remove it even with logs inside
}

resource "aws_s3_bucket_public_access_block" "trail" {
  count                   = var.enable_trail ? 1 : 0
  bucket                  = aws_s3_bucket.trail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  count  = var.enable_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  rule {
    id     = "expire-after-7-days"
    status = "Enabled"
    filter {}
    expiration { days = 7 }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  count  = var.enable_trail ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail[0].arn
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail[0].arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      },
    ]
  })
}

resource "aws_cloudtrail" "this" {
  count                         = var.enable_trail ? 1 : 0
  name                          = "minisiem-trail"
  s3_bucket_name                = aws_s3_bucket.trail[0].id
  is_multi_region_trail         = true
  include_global_service_events = true
  depends_on                    = [aws_s3_bucket_policy.trail]
}
