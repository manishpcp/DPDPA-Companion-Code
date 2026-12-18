cd terraform
terraform init -backend-config=backend.hcl
terraform plan  -var-file=env/prod.tfvars -out=tfplan
terraform show -json tfplan > ../plan.json          # input to the OPA gate and the AI review
terraform apply tfplan
