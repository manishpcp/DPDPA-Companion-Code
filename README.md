# The DPDPA Compliance Engineering Handbook

**Manish Kumar · First edition · December 2026**

A practical guide to implementing India’s Digital Personal Data Protection Act and Rules with AWS, Terraform, AI, and continuous compliance automation. Follow a personal data workflow from discovery and consent through retention, erasure, and breach response, then see how to collect evidence that the controls are working.

**[Get the ebook on Gumroad](https://manishpcp.gumroad.com/l/dpdpa-compliance-engineering-handbook)** · [Browse chapter examples](#browse-by-chapter) · [Explore the AWS landing zone](landing-zone/README.md)

## What you’ll learn

- **Map personal data and plan implementation.** Assess readiness, inventory personal data with AI-assisted discovery, and document records of processing.
- **Design privacy workflows.** Build notices and consent flows, and work through data minimisation, retention, erasure, and Data Principal requests.
- **Build and operate AWS controls.** Establish a security baseline, detect and respond to breaches, and automate evidence collection with a Terraform reference landing zone.
- **Govern vendors, transfers, and AI.** Assess processors and cross-border transfers, and apply privacy controls to LLMs, training data, and automated decisions.

The handbook includes **24 chapters and six appendices**. The appendices provide an Act and Rules quick reference, comparisons with other privacy regimes, templates, a readiness checklist, an internal audit questionnaire, and a code and prompt index.

If you work in platform engineering, architecture, or security, start with data discovery, security safeguards, and the landing zone. If you work in privacy, governance, or internal audit, start with applicability, readiness, Data Principal rights, and the appendix templates and checklists.

## Get the code that matches the ebook

Clone the companion repository and check out the revision used in the December 2026 edition. Use Bash on Linux or macOS, or Git Bash or WSL on Windows.

```bash
git clone --branch main https://github.com/manishpcp/DPDPA-Companion-Code.git dpdpa-handbook-code
cd dpdpa-handbook-code
git switch --detach 59fe09f7fc42ab7eced61674632186f3193d6fa4
```

For a first example, configure AWS CLI v2 with read access to a sandbox account and run the [Chapter 1 readiness probe](chapter-1/block-002.sh). It checks caller identity, Region opt-in status, and selected AWS security settings.

```bash
bash chapter-1/block-002.sh
```

Review each example and its chapter instructions before running it. Some scripts change AWS resources. For the Terraform project, start with the prerequisites and local validation commands in the [AWS landing zone guide](landing-zone/README.md).

## Browse by chapter

| Chapters | Topics and examples |
| --- | --- |
| [1](chapter-1/) · [2](chapter-2/) · [3](chapter-3/) · [4](chapter-4/) | DPDPA fundamentals, applicability, Act and Rules references, and readiness checks |
| [5](chapter-5/) · [6](chapter-6/) · [7](chapter-7/) · [8](chapter-8/) | Data discovery, records of processing, consent, notices, retention, and erasure |
| [9](chapter-9/) · [10](chapter-10/) · [11](chapter-11/) · [12](chapter-12/) | AWS safeguards, breach response, processor assessment, and Data Principal rights |
| [13](chapter-13/) · [14](chapter-14/) · [15](chapter-15/) · [16](chapter-16/) | Children’s data, verifiable consent, grievances, governance, and Significant Data Fiduciaries |
| [17](chapter-17/) · [18](chapter-18/) · [19](chapter-19/) · [20](chapter-20/) | Consent Managers, cross-border transfers, exemptions, and the Data Protection Board |
| [21](chapter-21/) · [22](chapter-22/) · [23](chapter-23/) · [24](chapter-24/) | Penalties, related laws, AI and personal data, and the AWS landing zone |

Chapter folders include numbered code blocks and, where applicable, Terraform modules. For an example from a specific manuscript section or appendix, use the [extracted examples](landing-zone/book-extracts/) and the [source index](landing-zone/book-extracts/manifest.csv), which maps each block to its source heading, line number, and review status.

## Attribution and use

Copyright © 2026 Manish Kumar. The companion material may be used for personal or internal organisational use with source attribution. See the [companion source and attribution notes](landing-zone/README.md#source-and-attribution). Use the examples as engineering reference material and seek qualified legal advice for legal decisions.
