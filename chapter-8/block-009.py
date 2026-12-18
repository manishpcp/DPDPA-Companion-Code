#!/usr/bin/env python3
"""
erasure_orchestrator.py - dry-run-first erasure with tombstones and a tamper-evident evidence log.

Environment variables (no hardcoded values):
  AWS_REGION                 Region for API calls                              (default: ap-south-1)
  CANDIDATES_FILE            File with one subject ID per line                 (required)
  TARGETS_FILE               JSON targets file; ${VAR} expanded from env       (required)
  STATE_TABLE                DynamoDB table, key 'subject_id', attributes
                             notice_sent_at, last_activity_at (ISO-8601), legal_hold (bool)   (required)
  TOMBSTONE_TABLE            DynamoDB table, key 'subject_hmac'                (required)
  EVIDENCE_HMAC_SECRET_ID    Secrets Manager ID of the HMAC key                (required)
  EVIDENCE_BUCKET            S3 bucket for evidence logs                       (required for live runs)
  EVIDENCE_PREFIX            Key prefix for evidence                           (default: erasure-evidence/)
  EVIDENCE_KMS_KEY_ID        Optional KMS key for evidence objects
  DRY_RUN                    'false' to delete; anything else stays dry-run    (default: true)
  APPROVAL_TICKET            Required for live runs; recorded in evidence
  NOTICE_MIN_HOURS           Minimum hours between notice and erasure          (default: 48; VERIFY against Rules)
  MAX_SUBJECTS_PER_RUN       Blast-radius cap                                  (default: 1000)
  LOG_LEVEL                  Python logging level                              (default: INFO)

Exit codes: 0 success, 1 completed with failures or retained items, 2 configuration error, 3 AWS fatal error.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sys
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("erasure_orchestrator")


class ConfigError(Exception):
    """Raised for invalid or missing configuration."""


# ----------------------------------------------------------------------------- configuration
def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def load_config() -> dict:
    dry_run = os.environ.get("DRY_RUN", "true").strip().lower() != "false"
    cfg = {
        "region": os.environ.get("AWS_REGION", "ap-south-1"),
        "candidates_file": require("CANDIDATES_FILE"),
        "targets_file": require("TARGETS_FILE"),
        "state_table": require("STATE_TABLE"),
        "tombstone_table": require("TOMBSTONE_TABLE"),
        "hmac_secret_id": require("EVIDENCE_HMAC_SECRET_ID"),
        "evidence_bucket": os.environ.get("EVIDENCE_BUCKET", "").strip(),
        "evidence_prefix": os.environ.get("EVIDENCE_PREFIX", "erasure-evidence/"),
        "evidence_kms_key": os.environ.get("EVIDENCE_KMS_KEY_ID", "").strip(),
        "dry_run": dry_run,
        "approval_ticket": os.environ.get("APPROVAL_TICKET", "").strip(),
    }
    try:
        cfg["notice_min_hours"] = float(os.environ.get("NOTICE_MIN_HOURS", "48"))
        cfg["max_subjects"] = int(os.environ.get("MAX_SUBJECTS_PER_RUN", "1000"))
    except ValueError as exc:
        raise ConfigError("NOTICE_MIN_HOURS and MAX_SUBJECTS_PER_RUN must be numeric") from exc
    if not dry_run:
        if not cfg["approval_ticket"]:
            raise ConfigError("APPROVAL_TICKET is required for live runs")
        if not cfg["evidence_bucket"]:
            raise ConfigError("EVIDENCE_BUCKET is required for live runs")
    return cfg


def load_targets(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        text = os.path.expandvars(fh.read())
    if "${" in text:
        raise ConfigError("Targets file has unresolved ${VAR} placeholders; set the environment variables")
    targets = json.loads(text)
    for t in targets.get("dynamodb", []):
        if not t.get("table") or not t.get("partition_key"):
            raise ConfigError("Each dynamodb target needs 'table' and 'partition_key'")
    for t in targets.get("s3", []):
        tmpl = t.get("prefix_template", "")
        if not t.get("bucket") or "{subject_id}" not in tmpl or not tmpl.endswith("/"):
            raise ConfigError("Each s3 target needs 'bucket' and a 'prefix_template' containing {subject_id} and ending in '/'")
    for t in targets.get("lambda", []):
        if not t.get("function") or not t.get("label"):
            raise ConfigError("Each lambda target needs 'function' and 'label'")
    return targets


def load_subjects(path: str, cap: int) -> List[str]:
    with open(path, encoding="utf-8") as fh:
        subjects = list(dict.fromkeys(
            line.strip() for line in fh if line.strip() and not line.startswith("#")
        ))
    if len(subjects) > cap:
        raise ConfigError(f"{len(subjects)} candidates exceed MAX_SUBJECTS_PER_RUN={cap}; split the batch or raise the cap with approval")
    return subjects


# ----------------------------------------------------------------------------- evidence
class EvidenceLog:
    """Hash-chained JSONL log. Contains pseudonymous subject IDs and counts only."""

    def __init__(self, run_id: str, hmac_key: bytes, dry_run: bool, ticket: str):
        self.run_id, self.key, self.dry_run, self.ticket = run_id, hmac_key, dry_run, ticket
        self.prev = "0" * 64
        self.entries: List[dict] = []

    def pseudonym(self, subject_id: str) -> str:
        return hmac.new(self.key, subject_id.encode("utf-8"), hashlib.sha256).hexdigest()

    def add(self, subject_id: str, kind: str, label: str, action: str, count: int, outcome: str) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "dry_run": self.dry_run,
            "approval_ticket": self.ticket,
            "subject_hmac": self.pseudonym(subject_id),
            "target_kind": kind,
            "target_label": label,
            "action": action,
            "count": count,
            "outcome": outcome,
            "prev_hash": self.prev,
        }
        digest = hashlib.sha256(
            (self.prev + json.dumps(entry, sort_keys=True, separators=(",", ":"))).encode("utf-8")
        ).hexdigest()
        entry["entry_hash"] = digest
        self.prev = digest
        self.entries.append(entry)

    def to_jsonl(self) -> str:
        return "".join(json.dumps(e, sort_keys=True) + "\n" for e in self.entries)


# ----------------------------------------------------------------------------- eligibility
def parse_ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def check_eligibility(state_table, subject_id: str, now: datetime, min_hours: float) -> Tuple[bool, str]:
    item = state_table.get_item(Key={"subject_id": subject_id}, ConsistentRead=True).get("Item")
    if not item:
        return False, "NO_STATE_RECORD"
    if item.get("legal_hold") is True:
        return False, "LEGAL_HOLD"
    notice = parse_ts(item.get("notice_sent_at"))
    if notice is None:
        return False, "NO_NOTICE"
    if now - notice < timedelta(hours=min_hours):
        return False, "NOTICE_WINDOW_OPEN"
    last = parse_ts(item.get("last_activity_at"))
    if last is not None and last > notice:
        return False, "RE_ENGAGED_AFTER_NOTICE"
    return True, "ELIGIBLE"


# ----------------------------------------------------------------------------- erasure primitives
def erase_dynamodb(ddb_res, key_cache: Dict[str, List[str]], ddb_client, target: dict,
                   subject_id: str, dry_run: bool) -> int:
    table_name, pk = target["table"], target["partition_key"]
    if table_name not in key_cache:
        schema = ddb_client.describe_table(TableName=table_name)["Table"]["KeySchema"]
        key_cache[table_name] = [k["AttributeName"] for k in schema]
    key_names = key_cache[table_name]
    if key_names[0] != pk:
        raise ValueError(f"partition_key '{pk}' is not the table's hash key; GSI-based erasure is not supported here")

    table = ddb_res.Table(table_name)
    names = {f"#k{i}": n for i, n in enumerate(key_names)}
    kwargs = {
        "KeyConditionExpression": Key(pk).eq(subject_id),
        "ProjectionExpression": ",".join(names),
        "ExpressionAttributeNames": names,
    }
    count = 0
    writer = None if dry_run else table.batch_writer()
    try:
        while True:
            page = table.query(**kwargs)
            for item in page.get("Items", []):
                count += 1
                if writer is not None:
                    writer.delete_item(Key={n: item[n] for n in key_names})
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    finally:
        if writer is not None:
            writer.__exit__(None, None, None)  # flush remaining batched deletes
    return count


def erase_s3(s3, target: dict, subject_id: str, dry_run: bool) -> Tuple[int, int]:
    """Returns (found, retained). Retained covers errors such as Object Lock refusals."""
    bucket = target["bucket"]
    prefix = target["prefix_template"].format(subject_id=subject_id)
    found = retained = 0
    batch: List[dict] = []

    def flush() -> int:
        if dry_run or not batch:
            batch.clear()
            return 0
        resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": list(batch), "Quiet": True})
        batch.clear()
        return len(resp.get("Errors", []))

    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            batch.append({"Key": v["Key"], "VersionId": v["VersionId"]})
            found += 1
            if len(batch) == 1000:
                retained += flush()
    retained += flush()
    return found, retained


def erase_via_lambda(lam, function_name: str, subject_id: str, dry_run: bool) -> int:
    resp = lam.invoke(
        FunctionName=function_name,
        InvocationType="RequestResponse",
        Payload=json.dumps({"subject_id": subject_id, "dry_run": dry_run}).encode("utf-8"),
    )
    body = json.loads(resp["Payload"].read() or b"{}")
    if resp.get("FunctionError"):
        raise RuntimeError(f"Lambda reported an error: {body.get('errorType', 'unknown')}")
    return int(body.get("rows_affected", 0))


# ----------------------------------------------------------------------------- main flow
def process_subject(subject_id: str, cfg: dict, targets: dict, clients: dict, ev: EvidenceLog,
                    key_cache: Dict[str, List[str]]) -> str:
    now = datetime.now(timezone.utc)
    ok, reason = check_eligibility(clients["state"], subject_id, now, cfg["notice_min_hours"])
    if not ok:
        ev.add(subject_id, "gate", "eligibility", "SKIP", 0, reason)
        return reason

    all_ok, scope = True, []
    action = "COUNT" if cfg["dry_run"] else "DELETE"
    steps = (
        [("dynamodb", t["table"], lambda t=t: (erase_dynamodb(clients["ddb_res"], key_cache, clients["ddb"], t, subject_id, cfg["dry_run"]), 0)) for t in targets.get("dynamodb", [])]
        + [("s3", t["bucket"], lambda t=t: erase_s3(clients["s3"], t, subject_id, cfg["dry_run"])) for t in targets.get("s3", [])]
        + [("lambda", t["label"], lambda t=t: (erase_via_lambda(clients["lambda"], t["function"], subject_id, cfg["dry_run"]), 0)) for t in targets.get("lambda", [])]
    )
    for kind, label, fn in steps:
        try:
            found, retained = fn()
            outcome = "RETAINED_REVIEW" if retained else ("DRY_RUN_COUNT" if cfg["dry_run"] else "ERASED")
            if retained:
                all_ok = False
            ev.add(subject_id, kind, label, action, found, outcome)
            scope.append(label)
        except (ClientError, BotoCoreError, ValueError, RuntimeError) as exc:
            all_ok = False
            code = exc.response.get("Error", {}).get("Code", "ClientError") if isinstance(exc, ClientError) else type(exc).__name__
            LOG.warning("target %s failed for a subject (%s)", label, code)
            ev.add(subject_id, kind, label, action, 0, f"FAILED:{code}")

    if cfg["dry_run"]:
        return "DRY_RUN_OK" if all_ok else "DRY_RUN_ISSUES"
    if not all_ok:
        return "PARTIAL_NOT_TOMBSTONED"

    clients["tombstone"].put_item(Item={
        "subject_hmac": ev.pseudonym(subject_id),
        "erased_at": datetime.now(timezone.utc).isoformat(),
        "run_id": ev.run_id,
        "scope": scope,
    })
    clients["state"].delete_item(Key={"subject_id": subject_id})
    ev.add(subject_id, "journal", "tombstone", "WRITE", 1, "TOMBSTONED")
    return "ERASED"


def upload_evidence(s3, cfg: dict, ev: EvidenceLog) -> None:
    body = ev.to_jsonl()
    local = f"erasure_evidence_{ev.run_id}.jsonl"
    with open(local, "w", encoding="utf-8") as fh:
        fh.write(body)
    LOG.info("Evidence written locally to %s (chain head %s)", local, ev.prev)
    if cfg["evidence_bucket"]:
        kwargs = {
            "Bucket": cfg["evidence_bucket"],
            "Key": f"{cfg['evidence_prefix'].rstrip('/')}/{ev.run_id}.jsonl",
            "Body": body.encode("utf-8"),
            "ContentType": "application/x-ndjson",
            "ServerSideEncryption": "aws:kms",
        }
        if cfg["evidence_kms_key"]:
            kwargs["SSEKMSKeyId"] = cfg["evidence_kms_key"]
        s3.put_object(**kwargs)
        LOG.info("Evidence uploaded to the evidence bucket")


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ev: Optional[EvidenceLog] = None
    s3 = None
    cfg: dict = {}
    try:
        cfg = load_config()
        targets = load_targets(cfg["targets_file"])
        subjects = load_subjects(cfg["candidates_file"], cfg["max_subjects"])

        session = boto3.session.Session(region_name=cfg["region"])
        bcfg = Config(retries={"max_attempts": 10, "mode": "adaptive"})
        ddb_res = session.resource("dynamodb", config=bcfg)
        s3 = session.client("s3", config=bcfg)
        secret = session.client("secretsmanager", config=bcfg).get_secret_value(SecretId=cfg["hmac_secret_id"])
        hmac_key = (secret.get("SecretString") or "").encode("utf-8")
        if not hmac_key:
            raise ConfigError("HMAC secret is empty or binary; store the key as a string secret")

        clients = {
            "ddb": session.client("dynamodb", config=bcfg),
            "ddb_res": ddb_res,
            "s3": s3,
            "lambda": session.client("lambda", config=bcfg),
            "state": ddb_res.Table(cfg["state_table"]),
            "tombstone": ddb_res.Table(cfg["tombstone_table"]),
        }
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        ev = EvidenceLog(run_id, hmac_key, cfg["dry_run"], cfg["approval_ticket"] or "DRY_RUN")
        LOG.info("Run %s: %d candidates, dry_run=%s", run_id, len(subjects), cfg["dry_run"])

        results: Counter = Counter()
        key_cache: Dict[str, List[str]] = {}
        for sid in subjects:
            try:
                results[process_subject(sid, cfg, targets, clients, ev, key_cache)] += 1
            except (ClientError, BotoCoreError) as exc:
                code = exc.response.get("Error", {}).get("Code", "ClientError") if isinstance(exc, ClientError) else type(exc).__name__
                LOG.error("Subject-level AWS error (%s)", code)
                ev.add(sid, "gate", "subject", "ERROR", 0, f"FAILED:{code}")
                results["FAILED"] += 1

        LOG.info("Summary: %s", dict(results))
        bad = sum(v for k, v in results.items() if k in ("FAILED", "PARTIAL_NOT_TOMBSTONED", "DRY_RUN_ISSUES"))
        return 1 if bad else 0
    except ConfigError as exc:
        LOG.error("Configuration error: %s", exc)
        return 2
    except (ClientError, BotoCoreError, OSError, json.JSONDecodeError) as exc:
        LOG.error("Fatal error: %s", exc)
        return 3
    finally:
        if ev is not None and ev.entries and s3 is not None:
            try:
                upload_evidence(s3, cfg, ev)
            except (ClientError, BotoCoreError, OSError) as exc:
                LOG.error("Could not store evidence: %s", exc)


if __name__ == "__main__":
    sys.exit(main())
