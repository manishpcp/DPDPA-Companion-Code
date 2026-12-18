#!/usr/bin/env python3
"""Turn failed findings into validated, draft remediation tickets.

Usage: python findings_to_tickets.py failed_findings.json framework_map.json > tickets.json
Env:   BEDROCK_MODEL_ID (required), AWS_REGION, SECURITYHUB_REGION (optional)
Prompts are read from prompt_a.txt and prompt_b.txt (Section 7.2).
framework_map.json: {"S3.1": ["ISO 27001:2022 A.5.15", "ISO 27001:2022 A.8.3"], ...}  (team-maintained)
Every ticket is DRAFT. Nothing is executed or filed automatically.
"""
import json
import os
import re
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

CLAUSES = {"6(1)(a)", "6(1)(b)", "6(1)(c)", "6(1)(d)", "6(1)(e)", "6(1)(f)", "6(1)(g)", "UNSURE"}
ISO_TOKEN = re.compile(r"\bA\.\d{1,2}(?:\.\d{1,2})?\b")
SLA = {"CRITICAL": 3, "HIGH": 14, "MEDIUM": 45, "LOW": 90}
WRITE_VERBS = re.compile(r"\b(create|put|update|delete|remove|attach|detach|modify|enable|disable|apply)\b", re.I)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def call(client, model_id, prompt):
    try:
        resp = client.converse(modelId=model_id,
                               messages=[{"role": "user", "content": [{"text": prompt}]}],
                               inferenceConfig={"maxTokens": 2000, "temperature": 0.0})
    except (ClientError, BotoCoreError) as err:
        raise RuntimeError(f"Bedrock call failed: {err}") from err
    text = "".join(b.get("text", "") for b in resp["output"]["message"]["content"])
    try:
        return json.loads(text[text.index("{"): text.rindex("}") + 1])
    except ValueError as err:
        raise RuntimeError(f"Model did not return JSON: {text[:200]!r}") from err


def validate_mapping(m, finding, allowed_refs):
    problems = []
    if m.get("obligation_ref") not in CLAUSES:
        problems.append(f"obligation_ref {m.get('obligation_ref')!r} is not a known Rule 6 clause label")
    if m.get("control_id") != finding["control_id"]:
        problems.append("control_id does not match the finding")
    cited = set(m.get("references_cited", []))
    if not cited <= set(allowed_refs):
        problems.append(f"references not in allowed list: {sorted(cited - set(allowed_refs))}")
    # Catch ISO-style IDs smuggled into prose that were not supplied
    prose = " ".join(str(m.get(k, "")) for k in ("why_it_matters", "plain_language_risk", "evidence_gap"))
    stray = {t for t in ISO_TOKEN.findall(prose) if not any(t in r for r in allowed_refs)}
    if stray:
        problems.append(f"unsupplied clause-like identifiers in prose: {sorted(stray)}")
    if re.search(r"\b(is|are|remains?)\s+(fully\s+)?compliant\b", prose, re.I):
        problems.append("contains a compliance conclusion")
    return problems


def validate_ticket(t, finding):
    problems = []
    expected = SLA.get(finding.get("severity", "MEDIUM"), 45)
    if t.get("target_sla_days") != expected:
        problems.append(f"target_sla_days {t.get('target_sla_days')} differs from policy {expected}")
    for step in t.get("verification_steps", []):
        if WRITE_VERBS.search(step.split("--")[0]):
            problems.append(f"verification step may change state: {step[:80]!r}")
    if "human review" not in str(t.get("rollback_note", "")).lower():
        problems.append("rollback_note lacks the human-review statement")
    return problems


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    if not model_id:
        print("Set BEDROCK_MODEL_ID in the environment.", file=sys.stderr)
        return 2
    try:
        findings = json.loads(read(sys.argv[1]))
        framework_map = json.loads(read(sys.argv[2]))
        prompt_a, prompt_b = read("prompt_a.txt"), read("prompt_b.txt")
    except (OSError, json.JSONDecodeError) as err:
        print(f"Input error: {err}", file=sys.stderr)
        return 2

    client = boto3.client("bedrock-runtime")
    tickets = []
    for f in findings:
        allowed = [f["control_id"]] + framework_map.get(f["control_id"], [])
        entry = {"finding": f, "status": "DRAFT", "validation_problems": []}
        try:
            pa = (prompt_a.replace("{ALLOWED_REFERENCES_JSON}", json.dumps(allowed))
                          .replace("{FINDING_JSON}", json.dumps(f)))
            mapping = call(client, model_id, pa)
            entry["mapping"] = mapping
            entry["validation_problems"] += validate_mapping(mapping, f, allowed)
            if not entry["validation_problems"]:
                pb = prompt_b.replace("{MAPPING_JSON}", json.dumps(mapping))
                ticket = call(client, model_id, pb)
                entry["ticket"] = ticket
                entry["validation_problems"] += validate_ticket(ticket, f)
        except RuntimeError as err:
            entry["validation_problems"].append(str(err))
        if entry["validation_problems"]:
            entry["status"] = "REJECTED_VALIDATION"
        tickets.append(entry)

    json.dump(tickets, sys.stdout, indent=2, ensure_ascii=False)
    print()
    return 1 if any(t["status"] != "DRAFT" for t in tickets) else 0


if __name__ == "__main__":
    sys.exit(main())
