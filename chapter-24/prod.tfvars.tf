# Copy to prod.tfvars (keep out of version control if it contains account IDs you treat as sensitive).
name_prefix            = "dpdp"
primary_region         = "ap-south-1"
secondary_region       = "ap-south-2"
log_archive_account_id = "REPLACE_WITH_12_DIGIT_ID"
security_account_id    = "REPLACE_WITH_12_DIGIT_ID"
alert_email            = "privacy-alerts@example.com"
