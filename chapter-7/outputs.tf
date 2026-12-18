output "notice_bucket" {
  value = aws_s3_bucket.notices.id
}

output "evidence_bucket" {
  value = aws_s3_bucket.evidence.id
}

output "cloudfront_domain" {
  value = aws_cloudfront_distribution.notices.domain_name
}

output "cloudfront_distribution_id" {
  value = aws_cloudfront_distribution.notices.id
}

output "trail_name" {
  value = aws_cloudtrail.notices.name
}

output "appconfig_application_id" {
  value = aws_appconfig_application.notices.id
}

output "appconfig_environment_id" {
  value = aws_appconfig_environment.prod.environment_id
}

output "appconfig_profile_id" {
  value = aws_appconfig_configuration_profile.notice_versions.configuration_profile_id
}
