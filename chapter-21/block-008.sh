cd root
terraform init
terraform validate
terraform plan -var="aws_region=${AWS_REGION:-ap-south-1}"
terraform apply -var="aws_region=${AWS_REGION:-ap-south-1}"
