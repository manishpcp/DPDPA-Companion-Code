#!/usr/bin/env python3
"""Assemble and verify an inquiry evidence pack. Originals are never modified."""
import argparse
import datetime as dt
import glob
import hashlib
import json
import logging
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("inquiry_pack")
CHUNK = 1024 * 1024


class PackError(Exception):
    """Raised for expected, user-fixable failures."""


def env(name, required=True, default=None):
    value = os.environ.get(name, default)
    if required and not value:
        raise PackError(f"Missing required environment variable: {name}")
    return value


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def make_clients():
    cfg = Config(region_name=env("AWS_REGION"), retries={"max_attempts": 8, "mode": "adaptive"})
    return {
        "s3": boto3.client("s3", config=cfg),
        "sts": boto3.client("sts", config=cfg),
        "cloudtrail": boto3.client("cloudtrail", config=cfg),
        "auditmanager": boto3.client("auditmanager", config=cfg),
    }


# ----------------------------- collectors -----------------------------
def collect_local(spec, staging):
    found = []
    for pattern in spec["paths"]:
        for path in sorted(glob.glob(pattern, recursive=True)):
            if os.path.isfile(path):
                dest = staging / f"{len(found):04d}_{Path(path).name}"
                shutil.copy2(path, dest)  # copy only; source untouched
                found.append((dest, f"local:{path}"))
    if not found:
        LOG.warning("No files matched for category %s", spec["category"])
    return found


def collect_s3(spec, staging, clients):
    bucket = env(spec["bucket_env"])
    found, paginator = [], clients["s3"].get_paginator("list_objects_v2")
    limit = int(spec.get("max_objects", 1000))
    for page in paginator.paginate(Bucket=bucket, Prefix=spec["prefix"]):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith("/"):
                continue
            dest = staging / f"{len(found):04d}_{Path(obj['Key']).name}"
            clients["s3"].download_file(bucket, obj["Key"], str(dest))
            found.append((dest, f"s3://{bucket}/{obj['Key']}@{obj['LastModified'].isoformat()}"))
            if len(found) >= limit:
                LOG.warning("max_objects reached for %s", spec["category"])
                return found
    return found


def collect_cloudtrail(spec, staging, clients):
    eds = env(spec["eds_id_env"])
    statement = (spec["statement"].replace("{EDS}", eds)
                 .replace("{START}", env("INQUIRY_WINDOW_START"))
                 .replace("{END}", env("INQUIRY_WINDOW_END")))
    ct = clients["cloudtrail"]
    query_id = ct.start_query(QueryStatement=statement)["QueryId"]
    deadline = time.time() + int(env("QUERY_TIMEOUT_SECONDS", False, "600"))
    while True:
        status = ct.describe_query(EventDataStore=eds, QueryId=query_id)["QueryStatus"]
        if status == "FINISHED":
            break
        if status in ("FAILED", "CANCELLED", "TIMED_OUT"):
            raise PackError(f"CloudTrail Lake query {query_id} ended with status {status}")
        if time.time() > deadline:
            raise PackError(f"CloudTrail Lake query {query_id} exceeded local timeout")
        time.sleep(3)
    dest = staging / f"{spec['name']}_{query_id}.jsonl"
    token = None
    with open(dest, "w", encoding="utf-8") as out:
        out.write(json.dumps({"_query_id": query_id, "_statement": statement}) + "\n")
        while True:
            kwargs = {"EventDataStore": eds, "QueryId": query_id}
            if token:
                kwargs["NextToken"] = token
            res = ct.get_query_results(**kwargs)
            for row in res.get("QueryResultRows", []):
                merged = {}
                for cell in row:
                    merged.update(cell)
                out.write(json.dumps(merged, default=str) + "\n")
            token = res.get("NextToken")
            if not token:
                break
    return [(dest, f"cloudtrail-lake:{query_id}")]


def collect_audit_manager(spec, staging, clients):
    assessment = env(spec["assessment_id_env"])
    am, folders, token = clients["auditmanager"], [], None
    cap = int(spec.get("max_folders", 200))
    while len(folders) < cap:
        kwargs = {"assessmentId": assessment, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        res = am.get_evidence_folders_by_assessment(**kwargs)
        folders.extend(res.get("evidenceFolders", []))
        token = res.get("nextToken")
        if not token:
            break
    dest = staging / f"audit-manager-folders_{assessment}.json"
    dest.write_text(json.dumps(folders, default=str, indent=2), encoding="utf-8")
    return [(dest, f"auditmanager:{assessment}")]


def collect(spec, staging, clients):
    kind = spec["type"]
    if kind == "local":
        return collect_local(spec, staging)
    if kind == "s3":
        return collect_s3(spec, staging, clients)
    if kind == "cloudtrail_lake":
        return collect_cloudtrail(spec, staging, clients)
    if kind == "audit_manager":
        return collect_audit_manager(spec, staging, clients)
    raise PackError(f"Unknown source type: {kind}")


# ----------------------------- build -----------------------------
def object_exists(s3, bucket, key):
    try:
        s3.head_object(Bucket=bucket, Key=key)
        return True
    except ClientError as err:
        if err.response["Error"]["Code"] in ("404", "NoSuchKey", "NotFound"):
            return False
        raise


def build(config_path, dry_run):
    inquiry_id = env("INQUIRY_ID")
    bucket = env("EVIDENCE_BUCKET")
    kms_key = env("EVIDENCE_KMS_KEY_ID")
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    base = f"{config.get('prefix', 'inquiries')}/{inquiry_id}"
    clients = make_clients()
    caller = clients["sts"].get_caller_identity()["Arn"]

    items = []
    with tempfile.TemporaryDirectory(prefix="pack_") as tmp:
        tmp_path = Path(tmp)
        for source_index, spec in enumerate(config["sources"], start=1):
            category = spec["category"]
            staging = tmp_path / str(source_index)
            staging.mkdir(parents=True, exist_ok=True)
            LOG.info("Collecting category=%s type=%s", category, spec["type"])
            for local_path, source_ref in collect(spec, staging, clients):
                items.append({
                    "category": category,
                    "name": local_path.name,
                    "source_ref": source_ref,
                    "sha256": sha256_file(local_path),
                    "size": local_path.stat().st_size,
                    "collected_at": utcnow(),
                    "s3_key": f"{base}/artifacts/{category}/{source_index:04d}/{local_path.name}",
                    "_local": str(local_path),
                })

        if not items:
            raise PackError("Nothing collected; refusing to create an empty pack.")

        root = hashlib.sha256("".join(sorted(i["sha256"] for i in items)).encode()).hexdigest()
        manifest = {
            "inquiry_id": inquiry_id,
            "created_at": utcnow(),
            "assembled_by": caller,
            "item_count": len(items),
            "pack_root_sha256": root,
            "items": [{k: v for k, v in i.items() if not k.startswith("_")} for i in items],
        }
        manifest_path = tmp_path / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        manifest_hash = sha256_file(manifest_path)
        (tmp_path / "manifest.json.sha256").write_text(f"{manifest_hash}  manifest.json\n", encoding="utf-8")
        index_path = tmp_path / "index.jsonl"
        index_path.write_text("\n".join(json.dumps(i) for i in manifest["items"]) + "\n", encoding="utf-8")

        LOG.info("Pack root=%s manifest_sha256=%s items=%d", root, manifest_hash, len(items))
        if dry_run:
            out_dir = Path(f"./dryrun_{inquiry_id}")
            out_dir.mkdir(exist_ok=True)
            for name in ("manifest.json", "manifest.json.sha256", "index.jsonl"):
                shutil.copy2(tmp_path / name, out_dir / name)
            LOG.info("Dry run complete; nothing uploaded. Review %s", out_dir)
            return 0

        s3 = clients["s3"]
        extra = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": kms_key}
        output_keys = [item["s3_key"] for item in items]
        output_keys.extend(f"{base}/{name}" for name in
                           ("manifest.json", "manifest.json.sha256", "index/index.jsonl"))
        for key in output_keys:
            if object_exists(s3, bucket, key):
                raise PackError(f"Refusing to overwrite existing evidence object: {key}")
        for item in items:
            s3.upload_file(item["_local"], bucket, item["s3_key"],
                           ExtraArgs={**extra, "Metadata": {"sha256": item["sha256"], "inquiry-id": inquiry_id}})
        s3.upload_file(str(manifest_path), bucket, f"{base}/manifest.json", ExtraArgs=extra)
        s3.upload_file(str(tmp_path / "manifest.json.sha256"), bucket, f"{base}/manifest.json.sha256", ExtraArgs=extra)
        s3.upload_file(str(index_path), bucket, f"{base}/index/index.jsonl", ExtraArgs=extra)
        LOG.info("Uploaded %d artefacts to s3://%s/%s", len(items), bucket, base)
    return 0


# ----------------------------- verify -----------------------------
def verify(inquiry_id):
    bucket = env("EVIDENCE_BUCKET")
    prefix = env("PACK_PREFIX", False, "inquiries")
    base = f"{prefix}/{inquiry_id}"
    s3 = make_clients()["s3"]
    mismatches = 0
    with tempfile.TemporaryDirectory(prefix="verify_") as tmp:
        manifest_file = Path(tmp) / "manifest.json"
        s3.download_file(bucket, f"{base}/manifest.json", str(manifest_file))
        with s3.get_object(Bucket=bucket, Key=f"{base}/manifest.json.sha256")["Body"] as body:
            recorded = body.read().decode().split()[0]
        actual = sha256_file(manifest_file)
        if recorded != actual:
            LOG.error("MANIFEST HASH MISMATCH recorded=%s actual=%s", recorded, actual)
            mismatches += 1
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        for item in manifest["items"]:
            local = Path(tmp) / "item.bin"
            s3.download_file(bucket, item["s3_key"], str(local))
            if sha256_file(local) != item["sha256"]:
                LOG.error("HASH MISMATCH %s", item["s3_key"])
                mismatches += 1
            local.unlink()
        root = hashlib.sha256("".join(sorted(i["sha256"] for i in manifest["items"])).encode()).hexdigest()
        if root != manifest["pack_root_sha256"]:
            LOG.error("PACK ROOT MISMATCH")
            mismatches += 1
    LOG.info("Verification %s (%d problem(s))", "FAILED" if mismatches else "PASSED", mismatches)
    return 2 if mismatches else 0


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--config", required=True)
    b.add_argument("--dry-run", action="store_true")
    v = sub.add_parser("verify")
    v.add_argument("--inquiry-id", required=True)
    args = parser.parse_args()
    try:
        return build(args.config, args.dry_run) if args.command == "build" else verify(args.inquiry_id)
    except PackError as err:
        LOG.error("%s", err)
        return 1
    except (ClientError, BotoCoreError) as err:
        LOG.error("AWS error: %s", err)
        return 1
    except (OSError, json.JSONDecodeError, KeyError) as err:
        LOG.error("Input error: %s", err)
        return 1


if __name__ == "__main__":
    sys.exit(main())
