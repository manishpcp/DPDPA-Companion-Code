#!/usr/bin/env python3
"""DPDPA penalty exposure model (illustrative Monte Carlo).

All inputs come from a YAML assumptions file. Nothing sensitive is hardcoded.
Optional AWS integrations (Security Hub posture, S3 upload) import boto3 lazily
and read region/bucket from environment variables:

    AWS_REGION       e.g. ap-south-1 (only needed for the AWS options)
    REPORT_BUCKET    S3 bucket for --upload-s3
    RESULTS_PREFIX   key prefix for uploads (default: exposure-results/)

Usage:
    python penalty_exposure_model.py --config assumptions.yaml --outdir ./out
    python penalty_exposure_model.py --config assumptions.yaml --outdir ./out \
        --sensitivity --use-security-hub --upload-s3

The output is a scenario model, not a forecast and not legal advice.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import yaml

LOG = logging.getLogger("penalty_model")


class ConfigError(Exception):
    """Raised when the assumptions file is missing or invalid."""


# --------------------------------------------------------------------------- #
# Configuration loading and validation
# --------------------------------------------------------------------------- #
def load_config(path: Path) -> tuple[dict, str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"Cannot read config {path}: {exc}") from exc
    try:
        cfg = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(cfg, dict):
        raise ConfigError("Config root must be a mapping")
    validate_config(cfg)
    return cfg, hashlib.sha256(raw).hexdigest()


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ConfigError(msg)


def validate_config(cfg: dict) -> None:
    for key in ("simulation", "risk_appetite", "systemic_shock",
                "security_hub", "heatmap_bands", "obligations"):
        _require(key in cfg, f"Missing top-level key: {key}")
    sim = cfg["simulation"]
    _require(int(sim["iterations"]) >= 1000, "simulation.iterations must be >= 1000")
    _require(float(sim["per_obligation_annual_cap_multiple"]) > 0,
             "per_obligation_annual_cap_multiple must be > 0")
    shock = cfg["systemic_shock"]
    _require(0 <= float(shock["annual_probability"]) <= 1,
             "systemic_shock.annual_probability must be in [0, 1]")
    _require(float(shock["frequency_multiplier"]) >= 1, "frequency_multiplier must be >= 1")
    _require(float(shock["severity_multiplier"]) >= 1, "severity_multiplier must be >= 1")
    bands = cfg["heatmap_bands"]
    for k in ("likelihood_upper_bounds", "impact_upper_bounds_inr_crore"):
        b = bands[k]
        _require(len(b) == 4 and all(b[i] < b[i + 1] for i in range(3)),
                 f"heatmap_bands.{k} needs 4 ascending values")
    seen = set()
    for ob in cfg["obligations"]:
        oid = ob.get("id")
        _require(bool(oid) and oid not in seen, f"Duplicate or missing obligation id: {oid}")
        seen.add(oid)
        _require(float(ob["ceiling_inr_crore"]) > 0, f"{oid}: ceiling must be > 0")
        _require(float(ob["incident_rate_per_year"]) >= 0, f"{oid}: incident rate must be >= 0")
        _require(0 <= float(ob["p_board_action_given_event"]) <= 1, f"{oid}: p_board_action must be in [0, 1]")
        _require(0 <= float(ob["control_effectiveness"]) <= 1, f"{oid}: control_effectiveness must be in [0, 1]")
        _require(float(ob["severity_beta"]["a"]) > 0 and float(ob["severity_beta"]["b"]) > 0,
                 f"{oid}: Beta parameters must be > 0")
        _require(float(ob["ancillary_cost_inr_crore"]["median"]) > 0
                 and float(ob["ancillary_cost_inr_crore"]["sigma"]) >= 0,
                 f"{oid}: ancillary cost median must be > 0 and sigma >= 0")


# --------------------------------------------------------------------------- #
# Optional AWS integrations (boto3 imported lazily)
# --------------------------------------------------------------------------- #
def fetch_security_hub_failed_findings(max_items: int = 5000) -> tuple[int, bool]:
    """Count ACTIVE, FAILED, HIGH/CRITICAL findings. Returns (count, truncated)."""
    region = os.environ.get("AWS_REGION")
    if not region:
        raise RuntimeError("AWS_REGION is not set")
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as exc:
        raise RuntimeError("boto3 is required for --use-security-hub") from exc

    client = boto3.client("securityhub", region_name=region)
    filters = {
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        "SeverityLabel": [{"Value": "HIGH", "Comparison": "EQUALS"},
                          {"Value": "CRITICAL", "Comparison": "EQUALS"}],
    }
    count = 0
    try:
        pages = client.get_paginator("get_findings").paginate(
            Filters=filters, PaginationConfig={"PageSize": 100, "MaxItems": max_items})
        for page in pages:
            count += len(page.get("Findings", []))
    except (ClientError, BotoCoreError) as exc:
        raise RuntimeError(f"Security Hub query failed: {exc}") from exc
    return count, count >= max_items


def upload_to_s3(files: list[tuple[Path, str]]) -> None:
    bucket = os.environ.get("REPORT_BUCKET")
    if not bucket:
        raise RuntimeError("REPORT_BUCKET is not set")
    prefix = os.environ.get("RESULTS_PREFIX", "exposure-results/").lstrip("/")
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as exc:
        raise RuntimeError("boto3 is required for --upload-s3") from exc
    s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION"))
    for path, subpath in files:
        key = f"{prefix}{subpath}"
        try:
            s3.upload_file(str(path), bucket, key, ExtraArgs={"ServerSideEncryption": "AES256"})
            LOG.info("Uploaded %s -> s3://%s/%s", path.name, bucket, key)
        except (ClientError, BotoCoreError) as exc:
            raise RuntimeError(f"Upload failed for {path.name}: {exc}") from exc


# --------------------------------------------------------------------------- #
# Simulation
# --------------------------------------------------------------------------- #
def effective_effectiveness(cfg: dict, failed_findings: int | None) -> dict[str, float]:
    """Control effectiveness per obligation, optionally degraded by Security Hub posture."""
    sh = cfg["security_hub"]
    reduction = 0.0
    if failed_findings is not None:
        ratio = min(1.0, failed_findings / float(sh["reference_failed_findings"]))
        reduction = ratio * float(sh["max_effectiveness_reduction"])
    out = {}
    for ob in cfg["obligations"]:
        ce = float(ob["control_effectiveness"])
        if ob.get("security_hub_linked") and reduction:
            ce *= (1.0 - reduction)
        out[ob["id"]] = ce
    return out


def simulate(cfg: dict, effectiveness: dict[str, float], iterations: int | None = None,
             lambda_scale: dict[str, float] | None = None) -> dict:
    sim = cfg["simulation"]
    n = int(iterations or sim["iterations"])
    rng = np.random.default_rng(int(sim["seed"]))
    shock_cfg = cfg["systemic_shock"]
    shock = rng.random(n) < float(shock_cfg["annual_probability"])
    freq_mult = np.where(shock, float(shock_cfg["frequency_multiplier"]), 1.0)
    sev_mult = np.where(shock, float(shock_cfg["severity_multiplier"]), 1.0)
    cap_mult = float(sim["per_obligation_annual_cap_multiple"])
    lambda_scale = lambda_scale or {}

    results, portfolio_pen, portfolio_anc = {}, np.zeros(n), np.zeros(n)
    for ob in cfg["obligations"]:
        oid = ob["id"]
        if ob.get("applies", True) is False:
            continue
        ceiling = float(ob["ceiling_inr_crore"])
        lam = (float(ob["incident_rate_per_year"]) * float(ob["p_board_action_given_event"])
               * (1.0 - effectiveness[oid]) * lambda_scale.get(oid, 1.0))
        counts = rng.poisson(lam * freq_mult)
        total = int(counts.sum())
        pen, anc = np.zeros(n), np.zeros(n)
        if total:
            idx = np.repeat(np.arange(n), counts)
            frac = rng.beta(float(ob["severity_beta"]["a"]), float(ob["severity_beta"]["b"]), size=total)
            per_event = ceiling * np.minimum(1.0, frac * sev_mult[idx])
            pen = np.bincount(idx, weights=per_event, minlength=n)
            a_cfg = ob["ancillary_cost_inr_crore"]
            anc_events = rng.lognormal(np.log(float(a_cfg["median"])), float(a_cfg["sigma"]), size=total)
            anc = np.bincount(idx, weights=anc_events, minlength=n)
            pen = np.minimum(pen, cap_mult * ceiling)
            mean_per_event = float(per_event.mean())
        else:
            a, b = float(ob["severity_beta"]["a"]), float(ob["severity_beta"]["b"])
            mean_per_event = ceiling * a / (a + b)
        portfolio_pen += pen
        portfolio_anc += anc
        results[oid] = {"penalty": pen, "ancillary": anc, "p_any": float((counts > 0).mean()),
                        "mean_per_event": mean_per_event, "lambda": lam}
    return {"n": n, "obligations": results, "portfolio_penalty": portfolio_pen,
            "portfolio_ancillary": portfolio_anc}


def summarise(x: np.ndarray) -> dict:
    p95 = float(np.percentile(x, 95))
    tail = x[x >= p95]
    return {"mean": float(x.mean()), "median": float(np.median(x)),
            "p90": float(np.percentile(x, 90)), "p95": p95,
            "p99": float(np.percentile(x, 99)),
            "expected_shortfall_95": float(tail.mean()) if tail.size else p95,
            "prob_any_penalty": float((x > 0).mean())}


def band(value: float, upper_bounds: list[float]) -> int:
    return int(np.searchsorted(np.array(upper_bounds, dtype=float), value, side="right")) + 1


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def build_outputs(cfg: dict, cfg_hash: str, run: dict, posture: dict) -> tuple[list[dict], dict]:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    run_id = f"{cfg_hash[:12]}-{cfg['simulation']['seed']}"
    portfolio = summarise(run["portfolio_penalty"])
    total_mean = portfolio["mean"] or 1.0
    bands = cfg["heatmap_bands"]
    meta = {ob["id"]: ob for ob in cfg["obligations"]}
    rows = []
    for oid, r in run["obligations"].items():
        s = summarise(r["penalty"])
        ob = meta[oid]
        rows.append({
            "run_id": run_id, "run_timestamp_utc": ts, "obligation_id": oid,
            "obligation_name": ob["name"], "act_ref": ob["act_ref"],
            "ceiling_inr_crore": ob["ceiling_inr_crore"],
            "annual_probability_any_action": round(r["p_any"], 5),
            "mean_penalty_per_action_inr_crore": round(r["mean_per_event"], 3),
            "likelihood_score": band(r["p_any"], bands["likelihood_upper_bounds"]),
            "impact_score": band(r["mean_per_event"], bands["impact_upper_bounds_inr_crore"]),
            "mean_annual_penalty_inr_crore": round(s["mean"], 3),
            "p95_annual_penalty_inr_crore": round(s["p95"], 3),
            "p99_annual_penalty_inr_crore": round(s["p99"], 3),
            "mean_annual_ancillary_inr_crore": round(float(r["ancillary"].mean()), 3),
            "share_of_portfolio_mean_pct": round(100.0 * s["mean"] / total_mean, 2),
        })
    rows.sort(key=lambda d: d["mean_annual_penalty_inr_crore"], reverse=True)
    threshold = float(cfg["risk_appetite"]["annual_penalty_threshold_inr_crore"])
    p_exceed = float((run["portfolio_penalty"] > threshold).mean())
    tolerance = float(cfg["risk_appetite"]["tolerance_probability"])
    summary = {
        "run_id": run_id, "run_timestamp_utc": ts, "config_sha256": cfg_hash,
        "model_version": cfg.get("meta", {}).get("version"),
        "status": "ILLUSTRATIVE SCENARIO MODEL - NOT A FORECAST, NOT LEGAL ADVICE",
        "iterations": run["n"], "seed": cfg["simulation"]["seed"],
        "numpy_version": np.__version__, "security_hub_posture": posture,
        "portfolio_penalty_inr_crore": portfolio,
        "portfolio_ancillary_mean_inr_crore": float(run["portfolio_ancillary"].mean()),
        "risk_appetite": {"threshold_inr_crore": threshold, "tolerance_probability": tolerance,
                          "probability_exceeding_threshold": p_exceed,
                          "within_appetite": p_exceed <= tolerance},
        "assumption_register": [
            {"id": ob["id"], "evidence_grade": ob.get("evidence_grade", "unrated"),
             "rationale": ob.get("rationale", ""), "applies": ob.get("applies", True)}
            for ob in cfg["obligations"]],
        "warnings": ["Inputs are judgement-based unless evidence_grade says otherwise.",
                     "Statutory ceilings are upper bounds, not expected penalties.",
                     "Verify every Section, Rule, ceiling and commencement date against the Gazette."],
    }
    return rows, summary


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def run_sensitivity(cfg: dict, effectiveness: dict[str, float]) -> list[dict]:
    n = min(int(cfg["simulation"]["iterations"]), 50000)
    base = summarise(simulate(cfg, effectiveness, n)["portfolio_penalty"])
    rows = []
    for ob in cfg["obligations"]:
        if ob.get("applies", True) is False:
            continue
        for scale in (0.5, 1.5):
            s = summarise(simulate(cfg, effectiveness, n, {ob["id"]: scale})["portfolio_penalty"])
            rows.append({"obligation_id": ob["id"], "lambda_scale": scale,
                         "delta_portfolio_mean_inr_crore": round(s["mean"] - base["mean"], 3),
                         "delta_portfolio_p95_inr_crore": round(s["p95"] - base["p95"], 3)})
    rows.sort(key=lambda d: abs(d["delta_portfolio_p95_inr_crore"]), reverse=True)
    return rows


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DPDPA penalty exposure Monte Carlo model")
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--outdir", default=Path("out"), type=Path)
    ap.add_argument("--sensitivity", action="store_true", help="one-at-a-time frequency sensitivity")
    ap.add_argument("--use-security-hub", action="store_true", help="degrade linked controls by failed findings")
    ap.add_argument("--upload-s3", action="store_true", help="upload outputs to REPORT_BUCKET")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    try:
        cfg, cfg_hash = load_config(args.config)
    except ConfigError as exc:
        LOG.error("%s", exc)
        return 2

    posture: dict = {"used": False}
    failed = None
    if args.use_security_hub:
        try:
            failed, truncated = fetch_security_hub_failed_findings()
            posture = {"used": True, "failed_high_critical_findings": failed, "truncated": truncated}
            LOG.info("Security Hub failed HIGH/CRITICAL findings: %s", failed)
        except RuntimeError as exc:
            LOG.warning("Continuing WITHOUT Security Hub adjustment: %s", exc)
            posture = {"used": False, "error": str(exc)}

    effectiveness = effective_effectiveness(cfg, failed)
    run = simulate(cfg, effectiveness)
    rows, summary = build_outputs(cfg, cfg_hash, run, posture)

    try:
        args.outdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        LOG.error("Cannot create output directory: %s", exc)
        return 3
    heatmap = args.outdir / "heatmap.csv"
    write_csv(heatmap, rows)
    summary_path = args.outdir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    files = [(heatmap, f"heatmap/{summary['run_id']}.csv"), (summary_path, f"summary/{summary['run_id']}.json")]

    if args.sensitivity:
        sens = run_sensitivity(cfg, effectiveness)
        sens_path = args.outdir / "sensitivity.csv"
        write_csv(sens_path, sens)
        files.append((sens_path, f"sensitivity/{summary['run_id']}.csv"))

    p = summary["portfolio_penalty_inr_crore"]
    ra = summary["risk_appetite"]
    LOG.info("Portfolio annual penalties (INR crore): mean=%.2f p95=%.2f p99=%.2f ES95=%.2f",
             p["mean"], p["p95"], p["p99"], p["expected_shortfall_95"])
    LOG.info("P(penalties > %.0f crore) = %.2f%% (tolerance %.1f%%) -> within appetite: %s",
             ra["threshold_inr_crore"], 100 * ra["probability_exceeding_threshold"],
             100 * ra["tolerance_probability"], ra["within_appetite"])

    if args.upload_s3:
        try:
            upload_to_s3(files)
        except RuntimeError as exc:
            LOG.error("%s", exc)
            return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
