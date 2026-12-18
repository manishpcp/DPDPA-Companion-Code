#!/usr/bin/env python3
"""
DPDPA readiness roadmap and countdown report.

Reads a YAML file describing statutory phases and delivery waves, then reports:
  * days to each phase, with a warning if the dates are unverified or stale
  * per-wave slack, latest safe start, required FTE and status
  * dependency problems and schedule risks
  * a Mermaid Gantt chart you can paste into documentation

Environment variables (all optional)
------------------------------------
ROADMAP_CONFIG   Path to the YAML file (default: roadmap.yaml)
ROADMAP_OUT      Write the Markdown report to this path instead of stdout
STALE_DAYS       Days after which a phase verification is considered stale (default: 30)

Exit codes
----------
0 no errors, 1 schedule errors found, 2 configuration error, 3 file error
"""

from __future__ import annotations

import argparse
import datetime as dt
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("PyYAML is required: python3 -m pip install pyyaml\n")
    sys.exit(2)

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger("dpdpa-roadmap")


class ConfigError(Exception):
    """The YAML file is missing fields or is internally inconsistent."""


@dataclass
class Phase:
    id: str
    name: str
    date: dt.date
    rules: str = ""
    verified_on: Optional[dt.date] = None


@dataclass
class Wave:
    id: str
    name: str
    start: dt.date
    end: dt.date
    target_phase: str
    owner: str = "unassigned"
    effort_weeks: float = 0.0
    percent_complete: float = 0.0
    depends_on: List[str] = field(default_factory=list)
    overlap_ok_days: Optional[int] = None
    deliverables: List[str] = field(default_factory=list)


# ---------------------------------------------------------------- loading ---

def to_date(value, label: str) -> Optional[dt.date]:
    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError as exc:
        raise ConfigError(f"{label}: '{value}' is not an ISO date (YYYY-MM-DD)") from exc


def require(mapping: dict, key: str, label: str):
    if not isinstance(mapping, dict) or mapping.get(key) in (None, ""):
        raise ConfigError(f"{label}: missing required field '{key}'")
    return mapping[key]


def detect_cycle(waves: List[Wave]) -> None:
    graph = {w.id: w.depends_on for w in waves}
    state: Dict[str, int] = {}

    def visit(node: str, stack: List[str]) -> None:
        if state.get(node) == 1:
            raise ConfigError("Dependency cycle: " + " -> ".join(stack + [node]))
        if state.get(node) == 2:
            return
        state[node] = 1
        for nxt in graph.get(node, []):
            visit(nxt, stack + [node])
        state[node] = 2

    for node in graph:
        visit(node, [])


def load_config(path: str) -> Tuple[dict, Dict[str, Phase], List[Wave]]:
    try:
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("The top level of the YAML file must be a mapping")

    programme = raw.get("programme") or {}

    phases: Dict[str, Phase] = {}
    for i, item in enumerate(raw.get("phases") or []):
        label = f"phases[{i}]"
        pid = str(require(item, "id", label))
        if pid in phases:
            raise ConfigError(f"{label}: duplicate phase id '{pid}'")
        phases[pid] = Phase(
            id=pid,
            name=str(require(item, "name", label)),
            date=to_date(require(item, "date", label), f"{label}.date"),
            rules=str(item.get("rules", "")),
            verified_on=to_date(item.get("verified_on"), f"{label}.verified_on"),
        )
    if not phases:
        raise ConfigError("At least one phase is required")

    waves: List[Wave] = []
    seen = set()
    for i, item in enumerate(raw.get("waves") or []):
        label = f"waves[{i}]"
        wid = str(require(item, "id", label))
        if wid in seen:
            raise ConfigError(f"{label}: duplicate wave id '{wid}'")
        seen.add(wid)
        try:
            wave = Wave(
                id=wid,
                name=str(require(item, "name", label)),
                start=to_date(require(item, "start", label), f"{label}.start"),
                end=to_date(require(item, "end", label), f"{label}.end"),
                target_phase=str(require(item, "target_phase", label)),
                owner=str(item.get("owner", "unassigned")),
                effort_weeks=float(item.get("effort_weeks", 0)),
                percent_complete=float(item.get("percent_complete", 0)),
                depends_on=[str(d) for d in (item.get("depends_on") or [])],
                overlap_ok_days=(
                    int(item["overlap_ok_days"]) if item.get("overlap_ok_days") is not None else None
                ),
                deliverables=[str(d) for d in (item.get("deliverables") or [])],
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{label}: invalid numeric value ({exc})") from exc

        if wave.end < wave.start:
            raise ConfigError(f"{label}: end date is before start date")
        if not 0 <= wave.percent_complete <= 100:
            raise ConfigError(f"{label}: percent_complete must be between 0 and 100")
        if wave.target_phase not in phases:
            raise ConfigError(f"{label}: unknown target_phase '{wave.target_phase}'")
        waves.append(wave)

    if not waves:
        raise ConfigError("At least one wave is required")
    ids = {w.id for w in waves}
    for w in waves:
        for dep in w.depends_on:
            if dep not in ids:
                raise ConfigError(f"wave {w.id}: unknown dependency '{dep}'")
            if dep == w.id:
                raise ConfigError(f"wave {w.id}: cannot depend on itself")
    detect_cycle(waves)
    return programme, phases, waves


# --------------------------------------------------------------- analysis ---

def analyse(programme: dict, phases: Dict[str, Phase], waves: List[Wave],
            as_of: dt.date, stale_days: int) -> dict:
    buffer_days = int(programme.get("buffer_days", 21))
    default_overlap = int(programme.get("overlap_tolerance_days", 14))
    behind_tolerance = float(programme.get("behind_tolerance_pct", 20))
    findings: List[Tuple[str, str]] = []
    by_id = {w.id: w for w in waves}

    phase_rows = []
    for p in sorted(phases.values(), key=lambda x: x.date):
        delta = (p.date - as_of).days
        if delta < 0:
            state = f"in force for {-delta} days"
        elif delta == 0:
            state = "starts today"
        else:
            state = f"in {delta} days (~{delta / 7:.1f} weeks)"

        if p.verified_on is None:
            findings.append(("WARN", f"{p.id} date is not verified against official notifications "
                                     f"(set verified_on after checking)."))
        else:
            age = (as_of - p.verified_on).days
            if age > stale_days:
                findings.append(("WARN", f"{p.id} verification is {age} days old "
                                         f"(limit {stale_days}). Re-check notifications."))
        phase_rows.append({"phase": p, "delta": delta, "state": state})

    wave_rows = []
    for w in sorted(waves, key=lambda x: (x.start, x.id)):
        phase = phases[w.target_phase]
        duration = (w.end - w.start).days + 1
        latest_end = phase.date - dt.timedelta(days=buffer_days)
        latest_start = latest_end - dt.timedelta(days=duration - 1)
        slack = (phase.date - w.end).days
        elapsed_pct = 0.0
        if as_of >= w.start:
            elapsed_pct = min(1.0, ((as_of - w.start).days + 1) / duration) * 100
        fte = w.effort_weeks / (duration / 7.0)

        if w.percent_complete >= 100:
            status = "COMPLETE"
        elif as_of > w.end:
            status = "OVERDUE"
            findings.append(("ERROR", f"{w.id} ended {(as_of - w.end).days} days ago "
                                      f"at {w.percent_complete:.0f}% complete."))
        elif slack < 0:
            status = "LATE-PLAN"
            findings.append(("ERROR", f"{w.id} is planned to end {-slack} days after {phase.id} "
                                      f"({phase.date})."))
        elif w.percent_complete < elapsed_pct - behind_tolerance:
            status = "BEHIND"
            findings.append(("WARN", f"{w.id} is {w.percent_complete:.0f}% complete against "
                                     f"{elapsed_pct:.0f}% of its time elapsed."))
        elif slack < buffer_days:
            status = "AT-RISK"
            findings.append(("WARN", f"{w.id} finishes {slack} days before {phase.id}, "
                                     f"inside the {buffer_days}-day buffer."))
        else:
            status = "ON-TRACK"

        if latest_start < as_of and w.start > as_of:
            findings.append(("ERROR", f"{w.id} has not started and its latest safe start "
                                      f"({latest_start}) has already passed."))

        for dep_id in w.depends_on:
            dep = by_id[dep_id]
            overlap = (dep.end - w.start).days + 1 if dep.end >= w.start else 0
            allowed = w.overlap_ok_days if w.overlap_ok_days is not None else default_overlap
            if overlap > allowed:
                findings.append(("WARN", f"{w.id} starts {overlap} days before dependency {dep_id} "
                                         f"finishes (allowed {allowed})."))
            if dep.end > w.end:
                findings.append(("ERROR", f"{w.id} ends before its dependency {dep_id}."))

        wave_rows.append({
            "wave": w, "phase": phase, "slack": slack, "latest_start": latest_start,
            "fte": fte, "status": status,
        })

    findings.sort(key=lambda f: {"ERROR": 0, "WARN": 1}.get(f[0], 2))
    return {"phase_rows": phase_rows, "wave_rows": wave_rows, "findings": findings,
            "buffer_days": buffer_days}


# -------------------------------------------------------------- rendering ---

def safe_id(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", text).lower() or "x"


def safe_label(text: str) -> str:
    return re.sub(r"[:,;#]", " ", text)


def render_markdown(programme: dict, as_of: dt.date, result: dict) -> str:
    lines: List[str] = []
    name = programme.get("name", "DPDPA readiness programme")
    lines.append(f"# {name}: roadmap and countdown")
    lines.append("")
    lines.append(f"_As of {as_of.isoformat()}. Phase dates are planning dates and must be verified "
                 f"against official notifications._")
    lines.append("")

    upcoming = [r for r in result["phase_rows"] if r["delta"] > 0]
    if upcoming:
        nxt = upcoming[-1] if len(upcoming) == 1 else upcoming[0]
        main = upcoming[-1]
        lines.append(f"**Next phase:** {nxt['phase'].name} {nxt['state']}.  ")
        lines.append(f"**Main phase:** {main['phase'].name} {main['state']}.")
        lines.append("")

    lines.append("## Phase countdown")
    lines.append("")
    lines.append("| ID | Phase | Date | Rules | Status | Verified on |")
    lines.append("|---|---|---|---|---|---|")
    for r in result["phase_rows"]:
        p = r["phase"]
        lines.append(f"| {p.id} | {p.name} | {p.date} | {p.rules} | {r['state']} | "
                     f"{p.verified_on or 'NOT VERIFIED'} |")
    lines.append("")

    lines.append("## Waves")
    lines.append("")
    lines.append("| ID | Wave | Start | End | Target | Slack (d) | Latest safe start | "
                 "Effort (wks) | FTE | % done | Status |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|")
    total_effort = 0.0
    for r in result["wave_rows"]:
        w = r["wave"]
        total_effort += w.effort_weeks
        lines.append(f"| {w.id} | {w.name} | {w.start} | {w.end} | {w.target_phase} | {r['slack']} | "
                     f"{r['latest_start']} | {w.effort_weeks:g} | {r['fte']:.1f} | "
                     f"{w.percent_complete:.0f} | {r['status']} |")
    lines.append("")
    lines.append(f"Total planned effort: {total_effort:g} effort-weeks. "
                 f"Buffer before phase dates: {result['buffer_days']} days.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if result["findings"]:
        for sev, msg in result["findings"]:
            lines.append(f"- **{sev}**: {msg}")
    else:
        lines.append("- No findings.")
    lines.append("")

    lines.append("## Gantt (Mermaid)")
    lines.append("")
    lines.append("```mermaid")
    lines.append("gantt")
    lines.append(f"  title {safe_label(name)}")
    lines.append("  dateFormat YYYY-MM-DD")
    lines.append("  section Waves")
    earliest = min(r["wave"].start for r in result["wave_rows"])
    for r in result["wave_rows"]:
        w = r["wave"]
        tag = "crit, " if r["status"] in ("LATE-PLAN", "OVERDUE") else ""
        lines.append(f"  {w.id} {safe_label(w.name)} :{tag}{safe_id(w.id)}, {w.start}, {w.end}")
    lines.append("  section Phases")
    for r in result["phase_rows"]:
        p = r["phase"]
        if p.date >= earliest - dt.timedelta(days=30):
            lines.append(f"  {p.id} {safe_label(p.name)} :milestone, {safe_id(p.id)}, {p.date}, 0d")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------------- main ---

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="DPDPA roadmap and countdown report")
    parser.add_argument("--config", default=os.environ.get("ROADMAP_CONFIG", "roadmap.yaml"))
    parser.add_argument("--as-of", default=None, help="ISO date to report against (default: today)")
    parser.add_argument("--out", default=os.environ.get("ROADMAP_OUT"))
    parser.add_argument("--stale-days", type=int, default=int(os.environ.get("STALE_DAYS", "30")))
    parser.add_argument("--fail-on-warn", action="store_true", help="Exit 1 on warnings as well")
    args = parser.parse_args(argv)

    try:
        as_of = dt.date.fromisoformat(args.as_of) if args.as_of else dt.date.today()
    except ValueError:
        log.error("--as-of must be an ISO date (YYYY-MM-DD)")
        return 2

    try:
        programme, phases, waves = load_config(args.config)
    except OSError as exc:
        log.error("Cannot read %s: %s", args.config, exc)
        return 3
    except ConfigError as exc:
        log.error("Configuration problem: %s", exc)
        return 2

    result = analyse(programme, phases, waves, as_of, args.stale_days)
    report = render_markdown(programme, as_of, result)

    if args.out:
        try:
            parent = os.path.dirname(os.path.abspath(args.out))
            os.makedirs(parent, exist_ok=True)
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(report)
            log.info("Report written to %s", args.out)
        except OSError as exc:
            log.error("Cannot write %s: %s", args.out, exc)
            return 3
    else:
        print(report)

    errors = [f for f in result["findings"] if f[0] == "ERROR"]
    warns = [f for f in result["findings"] if f[0] == "WARN"]
    log.info("%d error(s), %d warning(s)", len(errors), len(warns))
    if errors or (args.fail_on_warn and warns):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
