provider "aws" {
  region = var.aws_region
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  common_tags = merge(var.tags, {
    Module  = "notice-hosting"
    Purpose = "dpdpa-notice-evidence"
  })
  trail_name = "${var.name_prefix}-notice-trail"
  trail_arn  = "arn:aws:cloudtrail:${var.aws_region}:${local.account_id}:trail/${local.trail_name}"
}

# ======================================================================
# Notice bucket: versioned, Object Lock, private, served only via CloudFront
# ======================================================================
resource "aws_s3_bucket" "notices" {
  bucket              = "${var.name_prefix}-notices-${local.account_id}"
  object_lock_enabled = true
  tags                = local.common_tags
}

resource "aws_s3_bucket_ownership_controls" "notices" {
  bucket = aws_s3_bucket.notices.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "notices" {
  bucket                  = aws_s3_bucket.notices.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "notices" {
  bucket = aws_s3_bucket.notices.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "notices" {
  bucket = aws_s3_bucket.notices.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256" # notices are public content; CloudFront OAC works with SSE-S3
    }
  }
}

resource "aws_s3_bucket_object_lock_configuration" "notices" {
  bucket = aws_s3_bucket.notices.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.notice_lock_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.notices]
}

resource "aws_s3_bucket_lifecycle_configuration" "notices" {
  bucket = aws_s3_bucket.notices.id

  rule {
    id     = "expire-old-noncurrent-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_version_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.notices]
}

data "aws_iam_policy_document" "notices_bucket" {
  statement {
    sid       = "AllowCloudFrontRead"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.notices.arn}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.notices.arn]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.notices.arn, "${aws_s3_bucket.notices.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "notices" {
  bucket = aws_s3_bucket.notices.id
  policy = data.aws_iam_policy_document.notices_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.notices]
}

# ======================================================================
# CloudFront: OAC, language negotiation function, security headers
# ======================================================================
resource "aws_cloudfront_origin_access_control" "notices" {
  name                              = "${var.name_prefix}-notices-oac"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_function" "language" {
  name    = "${var.name_prefix}-notice-language"
  runtime = "cloudfront-js-2.0"
  publish = true
  comment = "Maps /notices/<id>/ to /notices/<id>/<lang>/notice.html using cookie then Accept-Language"

  code = <<-EOT
    var SUPPORTED = ${jsonencode(var.languages)};
    var DEFAULT_LANG = ${jsonencode(var.default_language)};

    function pickLang(request) {
      var cookie = request.cookies && request.cookies["kk_lang"];
      if (cookie && SUPPORTED.indexOf(cookie.value) !== -1) { return cookie.value; }
      var header = request.headers && request.headers["accept-language"];
      var best = DEFAULT_LANG;
      var bestQuality = 0;
      if (header && header.value) {
        var parts = header.value.split(",");
        for (var i = 0; i < parts.length; i++) {
          var fields = parts[i].split(";");
          var tag = fields[0].trim().toLowerCase().split("-")[0];
          var quality = 1;
          for (var j = 1; j < fields.length; j++) {
            var parameter = fields[j].trim().match(/^q\s*=\s*(.*)$/i);
            if (parameter) {
              quality = Number(parameter[1]);
              break;
            }
          }
          if (quality > bestQuality && quality <= 1 && SUPPORTED.indexOf(tag) !== -1) {
            best = tag;
            bestQuality = quality;
          }
        }
      }
      return best;
    }

    function handler(event) {
      var request = event.request;
      var uri = request.uri;
      var bare = uri.match(/^\/notices\/([a-z0-9_\-]+)\/?$/);
      if (bare) {
        request.uri = "/notices/" + bare[1] + "/" + pickLang(request) + "/notice.html";
        return request;
      }
      if (/^\/notices\/[a-z0-9_\-]+\/[a-z]{2,3}\/?$/.test(uri)) {
        request.uri = uri.replace(/\/?$/, "/notice.html");
      }
      return request;
    }
  EOT
}

resource "aws_cloudfront_response_headers_policy" "notices" {
  name = "${var.name_prefix}-notices-headers"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      override                   = true
    }
    content_type_options {
      override = true
    }
    frame_options {
      frame_option = "DENY"
      override     = true
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }
    content_security_policy {
      content_security_policy = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
      override                = true
    }
  }
}

data "aws_cloudfront_cache_policy" "optimized" {
  name = "Managed-CachingOptimized"
}

resource "aws_cloudfront_distribution" "notices" {
  enabled         = true
  is_ipv6_enabled = true
  comment         = "${var.name_prefix} versioned DPDPA notices"
  aliases         = var.domain_aliases
  price_class     = "PriceClass_All"
  http_version    = "http2and3"

  origin {
    domain_name              = aws_s3_bucket.notices.bucket_regional_domain_name
    origin_id                = "notices-s3"
    origin_access_control_id = aws_cloudfront_origin_access_control.notices.id
  }

  default_cache_behavior {
    target_origin_id           = "notices-s3"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    compress                   = true
    cache_policy_id            = data.aws_cloudfront_cache_policy.optimized.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.notices.id

    function_association {
      event_type   = "viewer-request"
      function_arn = aws_cloudfront_function.language.arn
    }
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = var.acm_certificate_arn == ""
    acm_certificate_arn            = var.acm_certificate_arn == "" ? null : var.acm_certificate_arn
    ssl_support_method             = var.acm_certificate_arn == "" ? null : "sni-only"
    minimum_protocol_version       = var.acm_certificate_arn == "" ? null : "TLSv1.2_2021"
  }

  tags = local.common_tags
}

# ======================================================================
# CloudTrail data events for the notice bucket (who wrote or read which object)
# ======================================================================
resource "aws_s3_bucket" "trail_logs" {
  bucket = "${var.name_prefix}-notice-trail-${local.account_id}"
  tags   = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "trail_logs" {
  bucket                  = aws_s3_bucket.trail_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "trail_logs" {
  statement {
    sid       = "CloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail_logs.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid       = "CloudTrailWrite"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail_logs.arn}/AWSLogs/${local.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  policy = data.aws_iam_policy_document.trail_logs.json

  depends_on = [aws_s3_bucket_public_access_block.trail_logs]
}

resource "aws_cloudtrail" "notices" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  is_multi_region_trail         = false
  include_global_service_events = false
  enable_log_file_validation    = true

  # Data events only. Management events (for example bucket policy changes) are assumed
  # to be captured by your organisation trail.
  advanced_event_selector {
    name = "Notice object data events"

    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
    field_selector {
      field       = "resources.ARN"
      starts_with = ["${aws_s3_bucket.notices.arn}/"]
    }
  }

  tags       = local.common_tags
  depends_on = [aws_s3_bucket_policy.trail_logs]
}

# ======================================================================
# Evidence bucket: KMS, versioning, Object Lock for audit snapshots
# ======================================================================
data "aws_iam_policy_document" "evidence_key" {
  statement {
    sid       = "AccountAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "evidence" {
  description             = "${var.name_prefix} notice evidence key"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.evidence_key.json
  tags                    = local.common_tags
}

resource "aws_s3_bucket" "evidence" {
  bucket              = "${var.name_prefix}-notice-evidence-${local.account_id}"
  object_lock_enabled = true
  tags                = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.evidence.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.evidence_lock_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.evidence]
}

# ======================================================================
# AppConfig: which notice version each language and purpose uses
# ======================================================================
resource "aws_appconfig_application" "notices" {
  name        = "${var.name_prefix}-notices"
  description = "Notice version flags for DPDPA notices"
  tags        = local.common_tags
}

resource "aws_appconfig_environment" "prod" {
  name           = "prod"
  application_id = aws_appconfig_application.notices.id
  tags           = local.common_tags
}

resource "aws_appconfig_configuration_profile" "notice_versions" {
  application_id = aws_appconfig_application.notices.id
  name           = "notice-versions"
  location_uri   = "hosted"
  type           = "AWS.Freeform"
  tags           = local.common_tags
}

resource "aws_appconfig_hosted_configuration_version" "initial" {
  application_id           = aws_appconfig_application.notices.id
  configuration_profile_id = aws_appconfig_configuration_profile.notice_versions.configuration_profile_id
  description              = "Bootstrap notice flags; manage later changes from the release pipeline"
  content_type             = "application/json"
  content                  = jsonencode(var.initial_notice_flags)
}

resource "aws_appconfig_deployment_strategy" "gradual" {
  name                           = "${var.name_prefix}-notice-linear"
  deployment_duration_in_minutes = 20
  growth_factor                  = 25
  growth_type                    = "LINEAR"
  final_bake_time_in_minutes     = 10
  replicate_to                   = "NONE"
  tags                           = local.common_tags
}

resource "aws_appconfig_deployment" "initial" {
  application_id           = aws_appconfig_application.notices.id
  environment_id           = aws_appconfig_environment.prod.environment_id
  configuration_profile_id = aws_appconfig_configuration_profile.notice_versions.configuration_profile_id
  configuration_version    = aws_appconfig_hosted_configuration_version.initial.version_number
  deployment_strategy_id   = aws_appconfig_deployment_strategy.gradual.id
  tags                     = local.common_tags
}
