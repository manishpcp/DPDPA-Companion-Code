#!/usr/bin/env python3
"""Explainable request-pattern anomaly scoring for a Data Principal rights portal.

The scorer NEVER rejects a request. It routes each one to a verification path:
  STANDARD_VERIFY      normal identity verification
  STEP_UP_VERIFY       stronger verification (for example OTP to the contact already on file)
  HOLD_FOR_HUMAN       queue for a trained reviewer; the response clock keeps running

Input CSV columns (header required)
  request_id, timestamp (ISO 8601), request_type, source_ip, asn, user_agent, email, phone,
  free_text, authenticated (yes/no), high_impact (yes/no; for example account with wallet balance)

Optional environment variables
  DISPOSABLE_DOMAINS_FILE   path to a text file with one disposable e-mail domain per line
Usage
  python request_anomaly.py --input requests.csv --output scored.csv [--window-minutes 60]
  python request_anomaly.py --input requests.csv --output scored.csv --explain REQ-1001
"""
from __future__ import annotations

import argparse
import bisect
import csv
import hashlib
import ipaddress
import logging
import os
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOG = logging.getLogger("request_anomaly")
MODEL_VERSION = "2026.12-v1"  # record this next to every decision

REQUIRED = ["request_id", "timestamp", "request_type", "source_ip", "asn", "user_agent",
            "email", "phone", "free_text", "authenticated", "high_impact"]
DEFAULT_DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
                      "yopmail.com", "trashmail.com"}
SUSPICIOUS_UA = re.compile(r"(python-requests|curl/|wget|headless|phantomjs|scrapy|go-http-client|^$)", re.I)

# Illustrative weights. Calibrate on labelled history; review quarterly for false positives.
W = {"ip_burst_high": 25, "ip_burst_mid": 12, "subnet_burst": 15, "asn_concentration": 10,
     "duplicate_text_high": 20, "duplicate_text_mid": 10, "sequential_phone": 20,
     "disposable_email": 15, "metronomic": 15, "suspicious_ua": 10, "volume_spike": 10,
     "authenticated_credit": -25}
STEP_UP_AT, HOLD_AT = 40, 70


def parse_ts(value: str) -> datetime:
    stamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    if stamp.utcoffset() is None:
        raise ValueError("timestamp must include a UTC offset")
    return stamp.astimezone(timezone.utc)


def subnet_key(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "invalid"
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def text_key(text: str) -> str:
    t = re.sub(r"\d+", "#", (text or "").lower())
    t = re.sub(r"\s+", " ", t).strip()
    return hashlib.sha256(t.encode("utf-8")).hexdigest()[:16] if t else ""


def digits(value: str) -> int | None:
    d = re.sub(r"\D", "", value or "")
    return int(d[-10:]) if len(d) >= 7 else None


def count_in_window(sorted_times: list[datetime], t: datetime, window: timedelta) -> int:
    lo = bisect.bisect_left(sorted_times, t - window)
    hi = bisect.bisect_right(sorted_times, t + window)
    return hi - lo - 1  # exclude the event itself


def load(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            raise SystemExit(f"{path}: missing columns: {', '.join(missing)}")
        rows = []
        for n, row in enumerate(reader, start=2):
            if None in row or any(row[column] is None for column in REQUIRED):
                LOG.error("line %d: wrong number of CSV fields; row skipped", n)
                continue
            try:
                row["_ts"] = parse_ts(row["timestamp"])
            except (ValueError, AttributeError):
                LOG.error("line %d: bad timestamp '%s'; row skipped", n, row.get("timestamp"))
                continue
            rows.append(row)
        return rows


def disposable_domains() -> set[str]:
    path = os.environ.get("DISPOSABLE_DOMAINS_FILE")
    if not path:
        return set(DEFAULT_DISPOSABLE)
    try:
        return {l.strip().lower() for l in Path(path).read_text().splitlines() if l.strip()}
    except OSError as exc:
        LOG.warning("cannot read %s (%s); using defaults", path, exc)
        return set(DEFAULT_DISPOSABLE)


def build_indexes(rows: list[dict]) -> dict:
    idx = {k: defaultdict(list) for k in ("ip", "subnet", "asn", "text")}
    for r in rows:
        idx["ip"][r["source_ip"].strip()].append(r["_ts"])
        idx["subnet"][subnet_key(r["source_ip"])].append(r["_ts"])
        idx["asn"][r["asn"].strip()].append(r["_ts"])
        k = text_key(r["free_text"])
        if k:
            idx["text"][k].append(r["_ts"])
    for d in idx.values():
        for times in d.values():
            times.sort()
    phones = sorted((digits(r["phone"]), i) for i, r in enumerate(rows) if digits(r["phone"]) is not None)
    idx["phones"] = phones
    return idx


def metronomic_asns(idx: dict, min_events: int = 8) -> set[str]:
    out = set()
    for asn, times in idx["asn"].items():
        if len(times) < min_events:
            continue
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        mean = statistics.fmean(gaps)
        if mean > 0 and statistics.pstdev(gaps) / mean < 0.25:
            out.add(asn)
    return out


def hourly_spike_threshold(rows: list[dict]) -> tuple[set[str], float]:
    counts = Counter(r["_ts"].strftime("%Y-%m-%dT%H") for r in rows)
    if len(counts) < 6:
        return set(), 0.0
    vals = list(counts.values())
    med = statistics.median(vals)
    mad = statistics.median([abs(v - med) for v in vals]) or 1.0
    thr = med + 6 * mad
    return {h for h, c in counts.items() if c > thr}, thr


def score_all(rows: list[dict], window: timedelta) -> list[dict]:
    idx = build_indexes(rows)
    domains = disposable_domains()
    metro = metronomic_asns(idx)
    spike_hours, _ = hourly_spike_threshold(rows)
    phone_vals = [p for p, _ in idx["phones"]]
    results = []
    for i, r in enumerate(rows):
        t, reasons, score = r["_ts"], [], 0
        ip_n = count_in_window(idx["ip"][r["source_ip"].strip()], t, window)
        if ip_n >= 10:
            score += W["ip_burst_high"]; reasons.append(f"ip_burst_high({ip_n})")
        elif ip_n >= 5:
            score += W["ip_burst_mid"]; reasons.append(f"ip_burst_mid({ip_n})")
        sn = count_in_window(idx["subnet"][subnet_key(r["source_ip"])], t, window)
        if sn >= 25:
            score += W["subnet_burst"]; reasons.append(f"subnet_burst({sn})")
        asn_n = count_in_window(idx["asn"][r["asn"].strip()], t, window)
        if asn_n >= 40:
            score += W["asn_concentration"]; reasons.append(f"asn_concentration({asn_n})")
        k = text_key(r["free_text"])
        if k:
            dup = count_in_window(idx["text"][k], t, window)
            if dup >= 10:
                score += W["duplicate_text_high"]; reasons.append(f"duplicate_text_high({dup})")
            elif dup >= 4:
                score += W["duplicate_text_mid"]; reasons.append(f"duplicate_text_mid({dup})")
        pv = digits(r["phone"])
        if pv is not None:
            lo, hi = bisect.bisect_left(phone_vals, pv - 5), bisect.bisect_right(phone_vals, pv + 5)
            near = sum(1 for _, j in idx["phones"][lo:hi]
                       if j != i and abs((rows[j]["_ts"] - t).total_seconds()) <= window.total_seconds())
            if near >= 5:
                score += W["sequential_phone"]; reasons.append(f"sequential_phone({near})")
        dom = (r["email"].split("@")[-1] if "@" in r["email"] else "").strip().lower()
        if dom in domains:
            score += W["disposable_email"]; reasons.append("disposable_email")
        if r["asn"].strip() in metro:
            score += W["metronomic"]; reasons.append("metronomic_arrivals")
        if SUSPICIOUS_UA.search(r["user_agent"] or ""):
            score += W["suspicious_ua"]; reasons.append("suspicious_user_agent")
        if t.strftime("%Y-%m-%dT%H") in spike_hours:
            score += W["volume_spike"]; reasons.append("volume_spike_hour")
        if (r["authenticated"] or "").strip().lower() in {"y", "yes", "true", "1"}:
            score += W["authenticated_credit"]; reasons.append("authenticated_session(-)")
        score = max(0, min(100, score))
        high_impact = (r["high_impact"] or "").strip().lower() in {"y", "yes", "true", "1"}
        if score >= HOLD_AT:
            action = "HOLD_FOR_HUMAN"
        elif score >= STEP_UP_AT or (high_impact and r["request_type"].strip().lower() == "erasure"):
            action = "STEP_UP_VERIFY"
        else:
            action = "STANDARD_VERIFY"
        if high_impact and action == "STEP_UP_VERIFY" and score < STEP_UP_AT:
            reasons.append("high_impact_erasure(step-up by policy)")
        results.append({"request_id": r["request_id"], "timestamp": r["timestamp"],
                        "request_type": r["request_type"], "score": score, "action": action,
                        "reasons": ";".join(reasons), "model_version": MODEL_VERSION,
                        "cluster": f"{subnet_key(r['source_ip'])}|{r['asn'].strip()}"})
    return results


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--window-minutes", type=int, default=60)
    p.add_argument("--explain", help="print the reasons for one request_id")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")

    try:
        rows = load(Path(args.input))
    except OSError as exc:
        LOG.error("cannot read input: %s", exc)
        return 1
    if not rows:
        LOG.error("no valid rows to score")
        return 1
    results = score_all(rows, timedelta(minutes=args.window_minutes))
    results.sort(key=lambda x: -x["score"])
    try:
        with Path(args.output).open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(results[0].keys()))
            w.writeheader()
            w.writerows(results)
    except OSError as exc:
        LOG.error("cannot write output: %s", exc)
        return 1

    by_action = Counter(r["action"] for r in results)
    print(f"Scored {len(results)} requests (model {MODEL_VERSION}) -> {args.output}")
    for a in ("STANDARD_VERIFY", "STEP_UP_VERIFY", "HOLD_FOR_HUMAN"):
        print(f"  {a}: {by_action.get(a, 0)}")
    clusters = Counter(r["cluster"] for r in results if r["action"] == "HOLD_FOR_HUMAN")
    for cl, n in clusters.most_common(5):
        print(f"  cluster {cl}: {n} held")
    if args.explain:
        match = next((r for r in results if r["request_id"] == args.explain), None)
        print(f"{args.explain}: " + (f"score {match['score']} -> {match['action']} ({match['reasons']})"
                                     if match else "not found"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
