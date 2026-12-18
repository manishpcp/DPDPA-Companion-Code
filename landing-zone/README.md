# DPDPA Compliance Engineering Companion

Companion source for *The DPDPA Compliance Engineering Handbook* by Manish Kumar. The repository combines the Chapter 24 landing-zone project with code and configuration blocks extracted from the complete manuscript.

## Repository contents

- `terraform/`, `scripts/`, `policy/` and `.github/workflows/`: the Chapter 24 landing-zone project.
- `book-extracts/`: each fenced code/configuration block from the manuscript, arranged by chapter or appendix.
- `book-extracts/manifest.csv`: source chapter, nearest heading, manuscript line, fence language and extracted path for each block.

The extracts preserve the original examples except where the manifest records a repair. Each extract may require the setup described in its chapter. Use the manifest to trace each block to the manuscript and surrounding explanation. Appendix E identifies its Chapter 18 and Chapter 22 examples as verified, and marks selected Chapter 2, 4, 10 and 13 entries as brief-based. Everything extracted here is marked as not independently validated unless its source documentation says otherwise.

## Start with the landing zone

Review the Chapter 24 implementation guidance before using the Terraform project. In particular:

1. Install Terraform 1.10+ (required by S3 native state locking), AWS CLI v2, `jq`, and the tools configured by the repository (`tflint`, Checkov, OPA, Python).
2. Read `terraform/env/prod.tfvars.example` and the Terraform module documentation. Supply account-specific values outside version control.
3. Use a non-production AWS Organization and a sandbox OU for all plans and tests.
4. Review the IAM scopes, SCP behavior, key policies, retention, Region allow-lists, workflow permissions and change approvals for your environment.
5. Run formatting, validation and static checks before considering any plan. The bootstrap script and several book runbooks make AWS changes; inspect commands before running them.

From the repository root, install the locked providers and validate the configuration locally.

```bash
terraform -chdir=landing-zone/terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=landing-zone/terraform validate
```

The lock file records the AWS and Archive provider versions and checksums for Windows, Linux and macOS. Run these checks before preparing a plan against a sandbox Organization.

The code index and manuscript include examples that are illustrative, require human/legal review, or have not been independently tested. A successful parse or test does not establish legal compliance or production suitability. Never use real personal data or credentials in fixtures, prompts, plans or public issues.

## Source and attribution

Extracted from `DPDPA-Complete-Manuscript.md`, *The DPDPA Compliance Engineering Handbook*, First Edition, December 2026. Copyright © 2026 Manish Kumar. All rights reserved. The manuscript's stated permission for personal or internal organisational use with source attribution applies; no broader licence is granted by this repository.

Do not treat this repository as legal advice, a security guarantee, or an endorsement by AWS or any Indian Government authority. Verify legal and cloud-service requirements against current official sources and your own deployment context.
