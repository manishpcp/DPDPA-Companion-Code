#!/usr/bin/env python3
"""DPDPA landing-zone evidence collector: Lambda handler and CLI in one file.

Reads controls.json (control -> collector -> parameters), runs each collector against
AWS Config, Security Hub, Macie, CloudTrail, KMS and S3, and writes tamper-evident
evidence (JSON + SHA-256 manifest), a static dashboard and, monthly, an attestation pack.

Environment (no values hardcoded):
  AWS_REGION / AWS_DEFAULT_REGION   region of the security account tooling (e.g. ap-south-1)
  ALLOWED_REGIONS                   comma list of permitted India regions
  EVIDENCE_BUCKET, EVIDENCE_KMS_KEY_ARN   evidence destination (omit both for local --out)
  CONFIG_AGGREGATOR_NAME, CONFIG_RULE_PREFIX   organisation-wide Config view
  MGMT_AUDIT_ROLE_ARN               read-only role in the management account (CloudTrail)
  LOG_BUCKET_NAME, LAKE_EDS_ID      optional inputs for specific collectors
  ALERT_TOPIC_ARN                   SNS topic for failures
  CONTROLS_FILE                     path to controls.json (default: next to this file)
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import logging
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
LOG = logging.getLogger("evidence_collector")

PASS, FAIL, ERROR, NA = "PASS", "FAIL", "ERROR", "N/A"


class CollectorError(Exception):
    """Configuration problem inside a collector (reported as ERROR for that control)."""


def _region() -> str:
    value = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if not value:
        raise CollectorError("Set AWS_REGION or AWS_DEFAULT_REGION")
    return value


def _allowed_regions() -> list[str]:
    raw = os.environ.get("ALLOWED_REGIONS", "")
    return [r.strip() for r in raw.split(",") if r.strip()] or [_region()]


def _res(status: str, summary: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"status": status, "summary": summary, "details": details or {}}


def _client(service: str, assume_management: bool = False):
    if assume_management and os.environ.get("MGMT_AUDIT_ROLE_ARN"):
        creds = boto3.client("sts", region_name=_region()).assume_role(
            RoleArn=os.environ["MGMT_AUDIT_ROLE_ARN"],
            RoleSessionName="evidence-collector",
            DurationSeconds=900,
        )["Credentials"]
        return boto3.client(
            service,
            region_name=_region(),
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.client(service, region_name=_region())


# ----------------------------------------------------------------------------- collectors
def config_rule_compliance(params: dict[str, Any]) -> dict[str, Any]:
    prefix = os.environ.get("CONFIG_RULE_PREFIX", "dpdp-")
    names = [prefix + r for r in params["rules"]]
    aggregator = os.environ.get("CONFIG_AGGREGATOR_NAME", "").strip()
    client = _client("config")
    non_compliant: list[dict[str, Any]] = []
    insufficient: list[str] = []
    for name in names:
        if aggregator:
            token = None
            while True:
                kwargs: dict[str, Any] = {
                    "ConfigurationAggregatorName": aggregator,
                    "Filters": {"ConfigRuleName": name},
                }
                if token:
                    kwargs["NextToken"] = token
                resp = client.describe_aggregate_compliance_by_config_rules(**kwargs)
                for item in resp.get("AggregateComplianceByConfigRules", []):
                    ctype = item.get("Compliance", {}).get("ComplianceType")
                    if ctype == "NON_COMPLIANT":
                        non_compliant.append({"rule": name, "account": item.get("AccountId"), "region": item.get("AwsRegion")})
                    elif ctype == "INSUFFICIENT_DATA":
                        insufficient.append(name)
                token = resp.get("NextToken")
                if not token:
                    break
        else:
            resp = client.describe_compliance_by_config_rule(ConfigRuleNames=[name])
            for item in resp.get("ComplianceByConfigRules", []):
                ctype = item.get("Compliance", {}).get("ComplianceType")
                if ctype == "NON_COMPLIANT":
                    non_compliant.append({"rule": name, "account": "local", "region": _region()})
                elif ctype == "INSUFFICIENT_DATA":
                    insufficient.append(name)
    details = {"rules": names, "non_compliant": non_compliant, "insufficient_data": sorted(set(insufficient)),
               "scope": "organisation aggregator" if aggregator else "local account"}
    if non_compliant:
        return _res(FAIL, f"{len(non_compliant)} non-compliant rule/account/region combinations", details)
    return _res(PASS, f"{len(names)} rule(s) compliant", details)


def securityhub_findings(params: dict[str, Any]) -> dict[str, Any]:
    client = _client("securityhub")
    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}, {"Value": "NOTIFIED", "Comparison": "EQUALS"}],
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        "SeverityLabel": [{"Value": s, "Comparison": "EQUALS"} for s in params["severities"]],
    }
    count, samples = 0, []
    for page in client.get_paginator("get_findings").paginate(Filters=filters, PaginationConfig={"PageSize": 100}):
        for finding in page.get("Findings", []):
            count += 1
            if len(samples) < 10:
                samples.append({"id": finding.get("Id"), "title": finding.get("Title"),
                                "account": finding.get("AwsAccountId"),
                                "severity": finding.get("Severity", {}).get("Label")})
    details = {"severities": params["severities"], "open": count, "max_open": params["max_open"], "samples": samples}
    status = PASS if count <= params["max_open"] else FAIL
    return _res(status, f"{count} open finding(s); tolerance {params['max_open']}", details)


def macie_findings(params: dict[str, Any]) -> dict[str, Any]:
    client = _client("macie2")
    session = client.get_macie_session()
    if session.get("status") != "ENABLED":
        return _res(FAIL, "Macie is not enabled", {"status": session.get("status")})
    stats = client.get_finding_statistics(
        groupBy="severity.description",
        findingCriteria={"criterion": {"archived": {"eq": ["false"]}}},
    )
    counts = {g["groupKey"]: g["count"] for g in stats.get("countsByGroup", [])}
    high = counts.get("High", 0)
    status = PASS if high <= params["max_open_high"] else FAIL
    return _res(status, f"Macie enabled; {high} unarchived High finding(s)", {"counts": counts})


def cloudtrail_health(params: dict[str, Any]) -> dict[str, Any]:
    client = _client("cloudtrail", assume_management=True)
    trails = client.describe_trails(includeShadowTrails=False).get("trailList", [])
    problems: list[str] = []
    rows = []
    org = [t for t in trails if t.get("IsOrganizationTrail")]
    if params.get("require_org_trail") and not org:
        problems.append("No organization trail found")
    for trail in org or trails:
        arn = trail["TrailARN"]
        status = client.get_trail_status(Name=arn)
        row = {"trail": trail["Name"], "logging": status.get("IsLogging"),
               "validation": trail.get("LogFileValidationEnabled"), "multi_region": trail.get("IsMultiRegionTrail"),
               "kms": bool(trail.get("KmsKeyId")), "latest_delivery_error": status.get("LatestDeliveryError")}
        rows.append(row)
        if not row["logging"]:
            problems.append(f"{trail['Name']}: not logging")
        if not row["validation"]:
            problems.append(f"{trail['Name']}: log file validation off")
        if params.get("require_multi_region") and not row["multi_region"]:
            problems.append(f"{trail['Name']}: not multi-Region")
        if not row["kms"]:
            problems.append(f"{trail['Name']}: not KMS encrypted")
        if row["latest_delivery_error"]:
            problems.append(f"{trail['Name']}: delivery error {row['latest_delivery_error']}")
    details = {"trails": rows, "problems": problems}
    return _res(FAIL if problems else PASS, "; ".join(problems) or f"{len(rows)} trail(s) healthy", details)


def s3_object_lock(params: dict[str, Any]) -> dict[str, Any]:
    bucket = os.environ.get(params["bucket_env"], "").strip()
    if not bucket:
        raise CollectorError(f"Environment variable {params['bucket_env']} is not set")
    cfg = _client("s3").get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    rule = cfg.get("Rule", {}).get("DefaultRetention", {})
    days = rule.get("Days") or rule.get("Years", 0) * 365
    enabled = cfg.get("ObjectLockEnabled") == "Enabled"
    details = {"bucket": bucket, "enabled": enabled, "mode": rule.get("Mode"), "days": days, "min_days": params["min_days"]}
    ok = enabled and days >= params["min_days"]
    return _res(PASS if ok else FAIL, f"Object Lock {'on' if enabled else 'off'}; default retention {days} day(s)", details)


def kms_keys(params: dict[str, Any]) -> dict[str, Any]:
    allowed = set(_allowed_regions())
    issues: list[dict[str, Any]] = []
    checked = 0
    for region in sorted(allowed):
        kms = boto3.client("kms", region_name=region)
        for page in kms.get_paginator("list_keys").paginate():
            for key in page["Keys"]:
                meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
                if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") not in ("Enabled", "Disabled"):
                    continue
                checked += 1
                if params.get("india_only") and meta.get("MultiRegion"):
                    cfg = meta.get("MultiRegionConfiguration", {})
                    regions = [r["Region"] for r in cfg.get("ReplicaKeys", [])] + [cfg.get("PrimaryKey", {}).get("Region")]
                    outside = sorted({r for r in regions if r and r not in allowed})
                    if outside:
                        issues.append({"key": meta["Arn"], "issue": "MULTI_REGION_OUTSIDE_INDIA", "regions": outside})
                if (params.get("require_rotation") and meta.get("KeyState") == "Enabled"
                        and meta.get("KeySpec") == "SYMMETRIC_DEFAULT" and meta.get("Origin") == "AWS_KMS"):
                    if not kms.get_key_rotation_status(KeyId=key["KeyId"]).get("KeyRotationEnabled"):
                        issues.append({"key": meta["Arn"], "issue": "ROTATION_DISABLED"})
    details = {"checked": checked, "regions_scanned": sorted(allowed), "issues": issues,
               "scope_note": "This account only; organisation-wide key inventory comes from the Config aggregator."}
    return _res(FAIL if issues else PASS, f"{checked} customer-managed key(s) checked; {len(issues)} issue(s)", details)


def cloudtrail_lake_query(params: dict[str, Any]) -> dict[str, Any]:
    eds = os.environ.get("LAKE_EDS_ID", "").strip()
    if not eds:
        return _res(NA, "CloudTrail Lake not in use (closed to new customers from 31 May 2026)")
    since = (datetime.now(timezone.utc) - timedelta(days=int(params["days"]))).strftime("%Y-%m-%d %H:%M:%S")
    statement = params["sql_template"].format(eds=eds, since=since)
    client = _client("cloudtrail", assume_management=True)
    query_id = client.start_query(QueryStatement=statement)["QueryId"]
    for _ in range(30):
        state = client.describe_query(QueryId=query_id)["QueryStatus"]
        if state in ("FINISHED", "FAILED", "CANCELLED", "TIMED_OUT"):
            break
        time.sleep(2)
    else:
        raise CollectorError("CloudTrail Lake query did not finish in time")
    if state != "FINISHED":
        raise CollectorError(f"CloudTrail Lake query ended in state {state}")
    rows = client.get_query_results(QueryId=query_id).get("QueryResultRows", [])
    value = int(list(rows[0][0].values())[0]) if rows and rows[0] else 0
    status = PASS if value <= params["max_count"] else FAIL
    return _res(status, f"{value} matching event(s) in {params['days']} day(s)", {"query_id": query_id, "count": value})


COLLECTORS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "config_rule_compliance": config_rule_compliance,
    "securityhub_findings": securityhub_findings,
    "macie_findings": macie_findings,
    "cloudtrail_health": cloudtrail_health,
    "s3_object_lock": s3_object_lock,
    "kms_keys": kms_keys,
    "cloudtrail_lake_query": cloudtrail_lake_query,
}


# ----------------------------------------------------------------------------- storage
class Store:
    """S3 (KMS, Object Lock bucket) or a local directory for dry runs."""

    def __init__(self, local_dir: str | None = None) -> None:
        self.local = Path(local_dir) if local_dir else None
        self.bucket = os.environ.get("EVIDENCE_BUCKET", "").strip()
        self.key_arn = os.environ.get("EVIDENCE_KMS_KEY_ARN", "").strip()
        if not self.local and not self.bucket:
            raise CollectorError("Set EVIDENCE_BUCKET or pass --out DIR")
        self.s3 = None if self.local else boto3.client("s3", region_name=_region())

    def put(self, key: str, body: bytes, content_type: str = "application/json") -> str:
        digest = hashlib.sha256(body).hexdigest()
        if self.local:
            path = self.local / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        else:
            args: dict[str, Any] = {"Bucket": self.bucket, "Key": key, "Body": body, "ContentType": content_type,
                                    "ChecksumAlgorithm": "SHA256", "Metadata": {"sha256": digest}}
            if self.key_arn:
                args.update(ServerSideEncryption="aws:kms", SSEKMSKeyId=self.key_arn)
            self.s3.put_object(**args)
        return digest

    def read_prefix(self, prefix: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if self.local:
            for path in sorted((self.local / prefix).glob("*.json")):
                out.append(json.loads(path.read_text()))
            return out
        for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                body = self.s3.get_object(Bucket=self.bucket, Key=obj["Key"])["Body"].read()
                out.append(json.loads(body))
        return out


# ----------------------------------------------------------------------------- outputs
def render_dashboard(summary: dict[str, Any], records: list[dict[str, Any]]) -> str:
    colour = {PASS: "#1a7f37", FAIL: "#cf222e", ERROR: "#9a6700", NA: "#6e7781"}
    rows = "".join(
        f"<tr><td>{html.escape(r['control_id'])}</td><td>{html.escape(r['title'])}</td>"
        f"<td>{html.escape(r['dpdp_ref'])}</td>"
        f"<td style='color:{colour.get(r['status'], '#000')};font-weight:600'>{html.escape(r['status'])}</td>"
        f"<td>{html.escape(r['summary'])}</td></tr>"
        for r in records
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>DPDPA continuous compliance</title>"
        "<style>:root{color-scheme:light dark;--bg:#fff;--fg:#1f2328;--line:#d0d7de}"
        "@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--line:#30363d}}"
        "body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--fg);margin:1.5rem}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid var(--line);padding:.4rem .6rem;text-align:left;vertical-align:top}"
        ".wrap{overflow-x:auto}</style></head><body>"
        f"<h1>DPDPA continuous compliance</h1><p>Generated {html.escape(summary['generated_at'])} (UTC). "
        f"Pass {summary['counts'].get(PASS, 0)}, fail {summary['counts'].get(FAIL, 0)}, "
        f"error {summary['counts'].get(ERROR, 0)}, not applicable {summary['counts'].get(NA, 0)}. "
        f"Score {summary['score_percent']}%.</p>"
        "<div class='wrap'><table><thead><tr><th>Control</th><th>Title</th><th>DPDPA reference</th>"
        f"<th>Status</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table></div>"
        "<p>Machine-collected evidence. Human attestation is required for the monthly pack.</p></body></html>"
    )


def render_attestation(period: str, summary: dict[str, Any], records: list[dict[str, Any]], trend: dict[str, int]) -> str:
    lines = [
        f"# Monthly control attestation pack: {period}", "",
        f"Generated: {summary['generated_at']} (UTC). Score today: {summary['score_percent']}%.", "",
        "## Control results", "",
        "| Control | Title | DPDPA ref | Status | Days failing this month |", "|---|---|---|---|---|",
    ]
    for r in records:
        lines.append(f"| {r['control_id']} | {r['title']} | {r['dpdp_ref']} | {r['status']} | {trend.get(r['control_id'], 0)} |")
    lines += ["", "## Exceptions and compensating controls", "", "_Owner to complete for every FAIL or ERROR above._", "",
              "## Sign-off", "",
              "- Head of Privacy: ____________________  Date: ________",
              "- CISO: ____________________  Date: ________",
              "- Internal Audit (sample review): ____________________  Date: ________", "",
              "This pack is machine-collected evidence. It does not establish legal compliance."]
    return "\n".join(lines) + "\n"


def run_collection(mode: str, controls_file: str, store: Store, notify: bool) -> dict[str, Any]:
    controls = json.loads(Path(controls_file).read_text())["controls"]
    now = datetime.now(timezone.utc)
    day = f"{now:%Y/%m/%d}"
    records, manifest = [], []
    for control in controls:
        collector = COLLECTORS.get(control["collector"])
        try:
            if collector is None:
                raise CollectorError(f"Unknown collector {control['collector']!r}")
            result = collector(control.get("params", {}))
        except Exception as exc:  # noqa: BLE001 - one failing collector must not stop the evidence run
            LOG.warning("%s failed: %s", control["control_id"], exc)
            result = _res(ERROR, f"{type(exc).__name__}: {exc}")
        record = {k: control.get(k) for k in ("control_id", "register_ref", "title", "dpdp_ref", "collector")}
        record.update(result)
        record["collected_at"] = now.isoformat()
        body = json.dumps(record, indent=2, sort_keys=True, default=str).encode()
        key = f"evidence/{day}/{control['control_id']}.json"
        manifest.append({"control_id": control["control_id"], "key": key, "sha256": store.put(key, body), "status": record["status"]})
        records.append(record)
    counts: dict[str, int] = {}
    for r in records:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    scored = counts.get(PASS, 0) + counts.get(FAIL, 0) + counts.get(ERROR, 0)
    summary = {
        "generated_at": now.isoformat(), "mode": mode, "counts": counts,
        "score_percent": round(100 * counts.get(PASS, 0) / scored, 1) if scored else 100.0,
        "failing": [r["control_id"] for r in records if r["status"] in (FAIL, ERROR)],
        "results": {r["control_id"]: r["status"] for r in records},
    }
    manifest_body = json.dumps({"generated_at": summary["generated_at"], "items": manifest}, indent=2).encode()
    summary["manifest_sha256"] = store.put(f"manifest/{day}/manifest.json", manifest_body)
    summary_body = json.dumps(summary, indent=2, sort_keys=True).encode()
    store.put(f"summary/{day}.json", summary_body)
    store.put("latest/summary.json", summary_body)
    store.put("latest/dashboard.html", render_dashboard(summary, records).encode(), "text/html; charset=utf-8")
    if mode == "monthly":
        month = f"{now:%Y/%m}"
        trend: dict[str, int] = {}
        for daily in store.read_prefix(f"summary/{month}"):
            for cid, status in daily.get("results", {}).items():
                if status in (FAIL, ERROR):
                    trend[cid] = trend.get(cid, 0) + 1
        store.put(f"attestations/{now:%Y-%m}/attestation.md",
                  render_attestation(f"{now:%Y-%m}", summary, records, trend).encode(), "text/markdown; charset=utf-8")
    topic = os.environ.get("ALERT_TOPIC_ARN", "").strip()
    if notify and topic and summary["failing"]:
        boto3.client("sns", region_name=_region()).publish(
            TopicArn=topic, Subject="DPDPA landing zone: control failures",
            Message=json.dumps({"failing": summary["failing"], "score_percent": summary["score_percent"]}),
        )
    return summary


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    mode = (event or {}).get("mode", "daily")
    controls_file = os.environ.get("CONTROLS_FILE", "controls.json")
    if not os.path.isabs(controls_file):
        controls_file = str(Path(__file__).parent / controls_file)
    return run_collection(mode, controls_file, Store(), notify=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DPDPA landing-zone evidence collector")
    parser.add_argument("--mode", choices=["daily", "monthly"], default="daily")
    parser.add_argument("--controls", default=str(Path(__file__).parent / "controls.json"))
    parser.add_argument("--out", help="write evidence to this local directory instead of S3")
    parser.add_argument("--notify", action="store_true", help="publish failures to ALERT_TOPIC_ARN")
    args = parser.parse_args(argv)
    try:
        summary = run_collection(args.mode, args.controls, Store(args.out), args.notify)
    except (CollectorError, ClientError, BotoCoreError, OSError, json.JSONDecodeError) as exc:
        LOG.error("%s", exc)
        return 2
    print(json.dumps({k: summary[k] for k in ("generated_at", "counts", "score_percent", "failing")}, indent=2))
    return 1 if summary["failing"] else 0


if __name__ == "__main__":
    sys.exit(main())
