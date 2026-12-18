#!/usr/bin/env python3
"""Generate a crosswalk matrix, parameter baselines and a gap report from crosswalk.yaml.

Outputs (written to --outdir): crosswalk_matrix.csv, crosswalk_matrix.md,
parameters.csv, gaps.json and, with --xlsx and openpyxl installed, crosswalk.xlsx.

Exit codes: 0 ok, 1 validation errors or unreadable input, 2 --strict and gaps/warnings found.
"""
import argparse
import csv
import json
import sys
from datetime import date, datetime
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required: pip install pyyaml")

FRAMEWORKS = {
    "iso27001_2022": "ISO 27001:2022",
    "iso27701_2019": "ISO 27701",
    "soc2": "SOC 2",
    "nist_csf_2": "NIST CSF 2.0",
}
CONTROL_REQUIRED = ("id", "title", "domain", "owner")
OBLIGATION_REQUIRED = ("id", "regime", "ref", "summary")
INTERPRETATION_REQUIRED = ("id", "question", "decision", "approver", "review_by")


def load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError) as exc:
        sys.exit(f"Cannot read {path}: {exc}")
    if not isinstance(doc, dict):
        sys.exit(f"{path} must contain a YAML mapping at the top level")
    for key in ("regimes", "obligations", "controls"):
        doc.setdefault(key, [])
    doc.setdefault("interpretations", [])
    return doc


def to_date(value):
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").date()
    except ValueError:
        return None


def validate(doc):
    errors, warnings = [], []

    def dupes(items, label):
        seen = set()
        for item in items:
            i = item.get("id") if isinstance(item, dict) else None
            if i in seen:
                errors.append(f"duplicate {label} id: {i}")
            seen.add(i)
        return seen

    regime_ids = dupes(doc["regimes"], "regime")
    obligation_ids = dupes(doc["obligations"], "obligation")
    dupes(doc["controls"], "control")

    for o in doc["obligations"]:
        for field in OBLIGATION_REQUIRED:
            if not o.get(field):
                errors.append(f"obligation {o.get('id', '?')}: missing {field}")
        if o.get("regime") not in regime_ids:
            errors.append(f"obligation {o.get('id')}: unknown regime {o.get('regime')}")
        if o.get("verified") is True and not (o.get("verified_by") and to_date(o.get("verified_on"))):
            errors.append(f"obligation {o.get('id')}: verified=true needs verified_by and verified_on (YYYY-MM-DD)")

    for c in doc["controls"]:
        cid = c.get("id", "?")
        for field in CONTROL_REQUIRED:
            if not c.get(field):
                errors.append(f"control {cid}: missing {field}")
        for oid in c.get("satisfies", []):
            if oid not in obligation_ids:
                errors.append(f"control {cid}: satisfies unknown obligation {oid}")
        for key in c.get("frameworks", {}):
            if key not in FRAMEWORKS:
                errors.append(f"control {cid}: unknown framework key {key}")
        for p in c.get("parameters", []):
            if p.get("strictest") not in ("min", "max"):
                errors.append(f"control {cid}: parameter {p.get('name')} needs strictest: min|max")
            for reg, val in (p.get("values") or {}).items():
                if reg not in regime_ids:
                    errors.append(f"control {cid}: parameter {p.get('name')} uses unknown regime {reg}")
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    errors.append(f"control {cid}: parameter {p.get('name')}[{reg}] must be numeric (got {val!r})")

    for i in doc["interpretations"]:
        for field in INTERPRETATION_REQUIRED:
            if not i.get(field):
                errors.append(f"interpretation {i.get('id', '?')}: missing {field}")
        due = to_date(i.get("review_by"))
        if due is None:
            errors.append(f"interpretation {i.get('id')}: review_by must be YYYY-MM-DD")
        elif due < date.today() and i.get("status", "active") == "active":
            warnings.append(f"interpretation {i.get('id')}: review overdue since {due}")

    return errors, warnings


def build(doc):
    obligations = {o["id"]: o for o in doc["obligations"]}
    regimes = [r["id"] for r in doc["regimes"]]
    covered = {oid for c in doc["controls"] for oid in c.get("satisfies", [])}

    matrix = []
    for c in doc["controls"]:
        row = {"control_id": c["id"], "title": c["title"], "domain": c["domain"], "owner": c["owner"]}
        for reg in regimes:
            refs = (obligations[o]["ref"] for o in c.get("satisfies", []) if obligations[o]["regime"] == reg)
            row[reg] = "; ".join(dict.fromkeys(refs))
        for key, label in FRAMEWORKS.items():
            row[label] = ", ".join(c.get("frameworks", {}).get(key, []))
        matrix.append(row)

    params = []
    for c in doc["controls"]:
        for p in c.get("parameters", []):
            values = p.get("values") or {}
            if not values:
                continue
            pick = min if p["strictest"] == "min" else max
            baseline = pick(values.values())
            params.append({"control_id": c["id"], "parameter": p["name"], "rule": p["strictest"],
                           "baseline": baseline,
                           "driving_regimes": ", ".join(r for r, v in values.items() if v == baseline),
                           "values": json.dumps(values, sort_keys=True)})

    coverage = {}
    for reg in regimes:
        total = [o for o in obligations.values() if o["regime"] == reg]
        done = [o for o in total if o["id"] in covered]
        coverage[reg] = {"obligations": len(total), "mapped": len(done),
                         "percent": round(100 * len(done) / len(total), 1) if total else None}

    gaps = {
        "obligations_without_control": sorted(set(obligations) - covered),
        "obligations_unverified": sorted(o["id"] for o in obligations.values() if o.get("verified") is not True),
        "controls_without_obligations": sorted(c["id"] for c in doc["controls"] if not c.get("satisfies")),
        "controls_without_framework_mapping": sorted(c["id"] for c in doc["controls"] if not c.get("frameworks")),
        "regimes_without_obligations": sorted(r for r, v in coverage.items() if v["obligations"] == 0),
        "coverage_by_regime": coverage,
    }
    return matrix, params, gaps


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown(path, rows):
    if not rows:
        return
    cols = list(rows[0].keys())
    clean = lambda v: str(v).replace("|", "/").replace("\n", " ")
    lines = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    lines += ["| " + " | ".join(clean(r[c]) for c in cols) + " |" for r in rows]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_xlsx(path, matrix, params, gaps):
    try:
        from openpyxl import Workbook
    except ImportError:
        print("openpyxl not installed; skipping XLSX", file=sys.stderr)
        return
    wb = Workbook()
    ws = wb.active
    ws.title = "Matrix"
    for title, rows in (("Matrix", matrix), ("Parameters", params)):
        sheet = ws if title == "Matrix" else wb.create_sheet(title)
        if rows:
            sheet.append(list(rows[0].keys()))
            for r in rows:
                sheet.append(list(r.values()))
    gsheet = wb.create_sheet("Gaps")
    gsheet.append(["gap_type", "items"])
    for key, val in gaps.items():
        gsheet.append([key, json.dumps(val) if isinstance(val, dict) else ", ".join(val)])
    wb.save(path)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", default="crosswalk.yaml")
    ap.add_argument("--outdir", default="crosswalk_out")
    ap.add_argument("--strict", action="store_true", help="exit 2 if any gap or warning exists")
    ap.add_argument("--xlsx", action="store_true", help="also write crosswalk.xlsx (needs openpyxl)")
    args = ap.parse_args()

    doc = load(args.input)
    errors, warnings = validate(doc)
    for w in warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1

    matrix, params, gaps = build(doc)
    out = Path(args.outdir)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "crosswalk_matrix.csv", matrix)
    write_markdown(out / "crosswalk_matrix.md", matrix)
    write_csv(out / "parameters.csv", params)
    (out / "gaps.json").write_text(json.dumps({"warnings": warnings, **gaps}, indent=2), encoding="utf-8")
    if args.xlsx:
        write_xlsx(out / "crosswalk.xlsx", matrix, params, gaps)

    print(json.dumps({"controls": len(matrix), "coverage": gaps["coverage_by_regime"],
                      "uncovered_obligations": len(gaps["obligations_without_control"]),
                      "unverified_obligations": len(gaps["obligations_unverified"]), "outdir": str(out)}, indent=2))
    has_findings = bool(warnings or gaps["obligations_without_control"] or gaps["obligations_unverified"])
    return 2 if args.strict and has_findings else 0


if __name__ == "__main__":
    sys.exit(main())
