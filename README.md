# DPDPA Companion Code

Companion code, CLI snippets, and Terraform infrastructure-as-code extracted from the
[DPDPA Compliance Engineering Handbook](https://github.com/manishpcp/DPDPA-Companion-Code).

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

```bash
# Example: run chapter 1 readiness probe
cd chapter-1
chmod +x block-001.sh
./block-001.sh
```

All scripts are designed to run with read-only credentials in a non-production account first.
Review and adjust region, account, and resource IDs before production use.

## Source

Extracted from the [DPDPA Compliance Engineering Handbook manuscript](DPDPA-Complete-Manuscript.md).
Companion repository: https://github.com/manishpcp/DPDPA-Companion-Code.git

## License

Reference material. Not legal advice.
