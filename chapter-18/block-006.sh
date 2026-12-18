# Management account
terraform -chdir=guardrails init && terraform -chdir=guardrails apply -var 'target_ids=["<ou-id>"]'
# Workload account (run as the platform pipeline role)
terraform -chdir=bucket init && terraform -chdir=bucket apply
