# DPDPA Companion Code

Companion code, command-line examples, and Terraform modules for *The DPDPA
Compliance Engineering Handbook* by Manish Kumar.

## Companion ebook

The first edition (December 2026) covers how to implement India’s Digital
Personal Data Protection Act and Rules with AWS, Terraform, AI, and continuous
compliance automation. Its 24 chapters cover data discovery, consent and
notices, retention and erasure, breach response, Data Principal rights, and an
AWS reference landing zone. Six appendices include templates, an audit
questionnaire, and a code and prompt index.

[Get The DPDPA Compliance Engineering Handbook on Gumroad](https://manishpcp.gumroad.com/l/dpdpa-compliance-engineering-handbook)

Use the chapter folders below to find examples as you read, or start with the
[AWS landing zone guide](landing-zone/README.md) for the Terraform modules.

## Structure

```
chapter-1/   Why DPDPA Matters — CLI readiness probes, Terraform provider skeleton
chapter-2/   DPDPA Fundamentals — definitions, roles, scope, AWS CLI checks
chapter-3/   Anatomy of the Act and Rules — section-by-section code and policy snippets
chapter-4/   Phased Implementation Timeline — readiness checks, gap assessment scripts
chapter-5/   AI-Assisted Data Discovery, Mapping and RoPA — discovery automation
chapter-6/   Lawful Processing — consent architecture, legitimate use checks
chapter-7/   Notices That Work — notice generation and layered design snippets
chapter-8/   Purpose Limitation, Minimisation, Retention and Erasure — retention scripts
chapter-9/   Reasonable Security Safeguards — AWS control baseline, Security Hub, Config
chapter-10/  Personal Data Breach — detection, notification and response playbooks
chapter-11/  Processors, Vendors and Supply Chain — vendor assessment, contract snippets
chapter-12/  Data Principal Rights — access, correction, erasure, grievance automation
chapter-13/  Children and Persons with Disabilities — verifiable consent, age gates
chapter-14/  Duties of Data Principals — false claims, grievance KPI exports
chapter-15/  Governance — accountability, point of contact, policies, training
chapter-16/  Significant Data Fiduciaries — DPO, audits, DPIA, impact assessments
chapter-17/  Consent Managers — registration, interoperability, integration
chapter-18/  Cross-Border Transfers and Data Residency — transfer assessments, residency
chapter-19/  Exemptions, State Processing and Special Cases
chapter-20/  Data Protection Board — inquiries, undertakings, appeals automation
chapter-21/  Penalties, Liability and Financial Risk Quantification — penalty calculators
chapter-22/  Interplay With Other Laws — IT Act, CERT-In, sectoral regulators
chapter-23/  AI and Personal Data — LLM governance, training data, automated decisions
chapter-24/  The DPDPA Landing Zone — reference architecture, Terraform library, evidence automation
landing-zone/  Companion Terraform landing-zone modules (AWS)
```

## File naming

- `chapter-N/` — one folder per handbook chapter (24 chapters)
- `block-NNN.<ext>` — individual code blocks extracted from the handbook, numbered in order of appearance
- `main.tf`, `versions.tf`, `variables.tf`, `providers.tf`, `outputs.tf` — Terraform module files where present

## Languages

- `bash` / `sh` — AWS CLI and shell scripts
- `tf` / `hcl` — Terraform infrastructure-as-code
- `py` — Python automation scripts
- `json` — IAM policies, event templates, configuration
- `yml` / `yaml` — Kubernetes, Open Policy Agent, CI/CD
- `sql` — database queries
- `rego` — Open Policy Agent policies

## Usage

To reproduce the examples from the December 2026 edition, check out the revision
used in the ebook.

```bash
git clone --branch main https://github.com/manishpcp/DPDPA-Companion-Code.git dpdpa-handbook-code
cd dpdpa-handbook-code
git switch --detach 59fe09f7fc42ab7eced61674632186f3193d6fa4

# Example: run chapter 1 readiness probe
bash chapter-1/block-002.sh
```

Review each script before running it and start in a non-production account. Some
examples change AWS resources and require write permissions.

## License

Reference material. Not legal advice.
