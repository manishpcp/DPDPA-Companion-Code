#!/usr/bin/env python3
"""breach_clock.py - compute the notification clock register and a DRAFT breach report.

Runs as an AWS Lambda (lambda_handler) or locally:
  python breach_clock.py --title "Exposed bucket" --severity HIGH \
      --awareness 2026-12-05T10:42:00+05:30 --regimes DPDPA,CERTIN --no-upload

ALL periods below are placeholders to VERIFY against the Act, the Rules, CERT-In
directions, sector rules and your contracts. Internal targets are policy, not law.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import boto3
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("breach_clock")
LOG.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
if not LOG.handlers:
    logging.basicConfig(level=LOG.level)

IST = timezone(timedelta(hours=5, minutes=30), name="IST")

# kind: statutory_period | internal_target | contractual
DEFAULT_CLOCKS: list[dict[str, Any]] = [
    {"id": "CERTIN_REPORT", "regime": "CERTIN", "hours": 6, "kind": "statutory_period",
     "label": "Report to CERT-In", "basis": "CERT-In Directions, 28 Apr 2022"},
    {"id": "RBI_PARTNER_NOTICE", "regime": "RBI_PARTNER", "hours": 6, "kind": "contractual",
     "label": "Notify regulated payments partner", "basis": "Partner agreement / sector rule"},
    {"id": "DPDPA_BOARD_INITIAL", "regime": "DPDPA", "hours": 24, "kind": "internal_target",
     "label": "Initial intimation to the Data Protection Board",
     "basis": "Act s.8(6); Rule 7 'without delay'"},
    {"id": "DPDPA_PRINCIPAL_INTIMATION", "regime": "DPDPA", "hours": 48, "kind": "internal_target",
     "label": "Intimate each affected Data Principal",
     "basis": "Act s.8(6); Rule 7 'without delay'"},
    {"id": "DPDPA_BOARD_DETAILED", "regime": "DPDPA", "hours": 72, "kind": "statutory_period",
     "label": "Detailed report to the Board (longer period only if allowed by the Board)",
     "basis": "Rule 7"},
    {"id": "GDPR_AUTHORITY", "regime": "GDPR", "hours": 72, "kind": "statutory_period",
     "label": "GDPR supervisory authority (if risk and EU data subjects)", "basis": "GDPR Art. 33"},
    {"id": "CONTRACT_NOTICE", "regime": "CONTRACT", "hours": 24, "kind": "contractual",
     "label": "Contractual customer / partner notices", "basis": "Contract register"},
    {"id": "INSURER_NOTICE", "regime": "INSURER", "hours": 24, "kind": "contractual",
     "label": "Cyber insurer notice", "basis": "Policy conditions"},
]

SEVERITY_TO_IMPACT = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}


def parse_time(value: Any) -> datetime:
    """Parse ISO-8601 text or epoch seconds into an aware UTC datetime."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp is missing or not a string")
    text = value.strip().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _guardduty_label(score: float) -> str:
    if score >= 8.9:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def extract_signal(event: dict[str, Any]) -> dict[str, Any]:
    """Normalise GuardDuty / Macie / Security Hub / manual events. Unknowns stay unknown."""
    source = str(event.get("source", "unknown"))
    detail = event.get("detail") or {}
    signal: dict[str, Any] = {
        "source": source,
        "title": "Potential personal data breach",
        "severity": "MEDIUM",
        "resource": "unknown",
        "region": event.get("region", os.environ.get("AWS_REGION", "unknown")),
        "event_id": event.get("id", ""),
        "awareness_time": event.get("time"),
    }
    try:
        if source == "aws.guardduty":
            signal["title"] = detail.get("title", signal["title"])
            signal["severity"] = _guardduty_label(float(detail.get("severity", 0)))
            signal["resource"] = (detail.get("resource") or {}).get("resourceType", "unknown")
        elif source == "aws.macie":
            signal["title"] = detail.get("title", signal["title"])
            desc = ((detail.get("severity") or {}).get("description") or "MEDIUM").upper()
            signal["severity"] = desc if desc in SEVERITY_TO_IMPACT else "MEDIUM"
            bucket = ((detail.get("resourcesAffected") or {}).get("s3Bucket") or {}).get("name")
            signal["resource"] = f"s3:{bucket}" if bucket else "unknown"
        elif source == "aws.securityhub":
            findings = detail.get("findings") or [{}]
            first = findings[0]
            signal["title"] = first.get("Title", signal["title"])
            label = ((first.get("Severity") or {}).get("Label") or "MEDIUM").upper()
            signal["severity"] = label if label in SEVERITY_TO_IMPACT else "MEDIUM"
            resources = first.get("Resources") or [{}]
            signal["resource"] = resources[0].get("Id", "unknown")
        else:  # manual report or direct invocation
            signal["title"] = detail.get("title", event.get("title", signal["title"]))
            sev = str(detail.get("severity", event.get("severity", "HIGH"))).upper()
            signal["severity"] = sev if sev in SEVERITY_TO_IMPACT else "HIGH"
            signal["resource"] = detail.get("resource", event.get("resource", "unknown"))
            signal["awareness_time"] = (detail.get("awareness_time")
                                        or event.get("awareness_time") or event.get("time"))
    except (TypeError, ValueError, AttributeError) as exc:
        LOG.warning("Could not fully parse event from %s: %s", source, exc)

    if not signal["awareness_time"]:
        signal["awareness_time"] = datetime.now(timezone.utc).isoformat()
        signal["awareness_time_assumed"] = True
    return signal


def load_clocks() -> list[dict[str, Any]]:
    overrides: dict[str, Any] = {}
    raw = os.environ.get("CLOCK_OVERRIDES_JSON", "{}")
    try:
        overrides = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        LOG.error("CLOCK_OVERRIDES_JSON is not valid JSON; using defaults")
    clocks = []
    for clock in DEFAULT_CLOCKS:
        item = dict(clock)
        if item["id"] in overrides:
            try:
                item["hours"] = float(overrides[item["id"]])
                item["overridden"] = True
            except (TypeError, ValueError):
                LOG.error("Ignoring invalid override for %s", item["id"])
        clocks.append(item)
    return clocks


def build_register(awareness: datetime, regimes: set[str], now: datetime) -> list[dict[str, Any]]:
    register = []
    for clock in load_clocks():
        if clock["regime"] not in regimes:
            continue
        due = awareness + timedelta(hours=float(clock["hours"]))
        remaining = (due - now).total_seconds()
        register.append({
            "id": clock["id"], "regime": clock["regime"], "label": clock["label"],
            "kind": clock["kind"], "basis": clock["basis"], "hours": clock["hours"],
            "due_utc": due.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "due_ist": due.astimezone(IST).strftime("%Y-%m-%d %H:%M IST"),
            "hours_remaining": round(remaining / 3600, 2),
            "status": "OVERDUE" if remaining < 0 else "OPEN",
        })
    register.sort(key=lambda c: c["due_utc"])
    return register


def build_draft_report(incident_id: str, signal: dict[str, Any], awareness: datetime,
                       register: list[dict[str, Any]]) -> str:
    tbc = "[PENDING DPO REVIEW]"
    lines = [
        f"# DRAFT: NOT FOR SUBMISSION. Personal data breach report {incident_id}",
        "",
        "> Machine-assembled skeleton. Facts below come only from the triggering signal. "
        "Every bracketed field must be completed and verified by the DPO and Legal. "
        "Rule 7 content headings and all time periods must be verified against the official text.",
        "",
        "## Awareness",
        f"- Awareness time (UTC): {awareness.strftime('%Y-%m-%dT%H:%M:%SZ')}",
        f"- Awareness time (IST): {awareness.astimezone(IST).strftime('%Y-%m-%d %H:%M')}",
        f"- Source of awareness: {signal['source']} / event {signal.get('event_id') or 'n/a'}",
        f"- Awareness time assumed by system: {bool(signal.get('awareness_time_assumed'))}",
        "",
        "## A. Nature, extent, timing and location",
        f"- Triggering signal: {signal['title']} (severity {signal['severity']})",
        f"- Resource: {signal['resource']}; Region: {signal['region']}",
        f"- Nature of breach: {tbc}",
        f"- Data categories affected: {tbc}",
        f"- Number of Data Principals affected: {tbc}",
        f"- Start / end of exposure: {tbc}",
        f"- Likely impact: {tbc}",
        "",
        "## B. Broad facts: events, circumstances and reasons",
        f"- {tbc}",
        "",
        "## C. Mitigation measures taken or proposed",
        f"- {tbc}",
        "",
        "## D. Findings regarding the person who caused the breach (if known)",
        f"- {tbc}",
        "",
        "## E. Remedial measures to prevent recurrence",
        f"- {tbc}",
        "",
        "## F. Report on intimations to affected Data Principals",
        f"- Channels, dates, counts, delivery failures: {tbc}",
        "",
        "## Clock register",
        "| Clock | Kind | Due (IST) | Status |",
        "|---|---|---|---|",
    ]
    for item in register:
        lines.append(f"| {item['label']} | {item['kind']} | {item['due_ist']} | {item['status']} |")
    lines += ["", "## Approvals", "- Incident lead: ____  - DPO: ____  - Legal: ____  - Date/time: ____", ""]
    return "\n".join(lines)


def upload_draft(incident_id: str, body: str) -> Optional[str]:
    bucket = os.environ.get("DRAFT_BUCKET")
    if not bucket:
        return None
    kwargs: dict[str, Any] = {
        "Bucket": bucket, "Key": f"drafts/{incident_id}/breach-report-DRAFT.md",
        "Body": body.encode("utf-8"), "ContentType": "text/markdown",
    }
    key_arn = os.environ.get("KMS_KEY_ARN")
    if key_arn:
        kwargs.update({"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": key_arn})
    try:
        boto3.client("s3").put_object(**kwargs)
        return f"s3://{bucket}/{kwargs['Key']}"
    except (ClientError, BotoCoreError) as exc:
        LOG.error("Draft upload failed (clock results still returned): %s", exc)
        return None


def compute(event: dict[str, Any], upload: bool = True,
            regimes_override: Optional[set[str]] = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    signal = extract_signal(event)
    awareness = parse_time(signal["awareness_time"])
    env_regimes = os.environ.get("APPLICABLE_REGIMES", "DPDPA,CERTIN")
    regimes = regimes_override or {r.strip().upper() for r in env_regimes.split(",") if r.strip()}
    seed = signal.get("event_id") or uuid.uuid4().hex
    incident_id = f"PDB-{awareness:%Y%m%d}-{uuid.uuid5(uuid.NAMESPACE_URL, seed).hex[:6].upper()}"
    register = build_register(awareness, regimes, now)
    draft = build_draft_report(incident_id, signal, awareness, register)
    draft_uri = upload_draft(incident_id, draft) if upload else None

    severity = signal["severity"]
    requires_incident = severity in ("HIGH", "CRITICAL") or signal["source"] == "custom.privacy"
    lines = [f"{c['label']}: due {c['due_ist']} ({c['status']})" for c in register]
    message = (
        f"Incident {incident_id}: {signal['title']}\n"
        f"Severity (signal): {severity} | Resource: {signal['resource']}\n"
        f"Awareness (assumed from signal): {awareness.astimezone(IST):%Y-%m-%d %H:%M} IST\n\n"
        "NOTIFICATION CLOCKS (internal estimates; DPO must confirm awareness time and all periods):\n- "
        + "\n- ".join(lines)
        + f"\n\nDraft report: {draft_uri or 'not stored'}\n"
        "Do not send any AI- or machine-drafted text to a regulator without DPO and Legal approval."
    )
    return {
        "incident_id": incident_id, "title": signal["title"][:200], "source": signal["source"],
        "severity": severity, "impact": SEVERITY_TO_IMPACT.get(severity, 3),
        "requires_incident": requires_incident, "detected_epoch": int(awareness.timestamp()),
        "clocks": register, "draft_s3_uri": draft_uri,
        "sns_subject": f"[{severity}] Potential personal data breach {incident_id}"[:100],
        "sns_message": message,
    }


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    LOG.info("Received event from source=%s id=%s", event.get("source"), event.get("id"))
    return compute(event, upload=True)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Compute breach notification clocks (draft aid).")
    parser.add_argument("--event-file", help="JSON file with an EventBridge-style event")
    parser.add_argument("--title", default="Suspected personal data breach")
    parser.add_argument("--severity", default="HIGH", choices=sorted(SEVERITY_TO_IMPACT))
    parser.add_argument("--awareness", help="ISO-8601 awareness time (default: now)")
    parser.add_argument("--regimes", default=os.environ.get("APPLICABLE_REGIMES", "DPDPA,CERTIN"))
    parser.add_argument("--no-upload", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.event_file:
            with open(args.event_file, "r", encoding="utf-8") as handle:
                event = json.load(handle)
        else:
            event = {"source": "custom.privacy", "detail": {
                "title": args.title, "severity": args.severity,
                "awareness_time": args.awareness or datetime.now(timezone.utc).isoformat()}}
        regimes = {r.strip().upper() for r in args.regimes.split(",") if r.strip()}
        result = compute(event, upload=not args.no_upload, regimes_override=regimes)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
