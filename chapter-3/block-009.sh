export TF_VAR_assessment_owner_role_arn="${KK_ASSESSMENT_OWNER_ROLE_ARN:-}"
export TF_VAR_reports_bucket_name="${KK_REPORTS_BUCKET:-}"
terraform init  # backend-config as in Chapter 1
terraform plan -out=tfplan
