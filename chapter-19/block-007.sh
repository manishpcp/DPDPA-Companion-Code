cd example
terraform init
terraform plan  -var="aws_region=${AWS_REGION:-ap-south-1}" -out=tfplan
terraform apply tfplan
