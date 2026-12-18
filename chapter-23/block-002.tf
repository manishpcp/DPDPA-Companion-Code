terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.80.0" # Guardrail and invocation-logging resources need a recent provider; verify
    }
  }
}
