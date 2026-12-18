#!/usr/bin/env python3
"""Two-pass DPA clause review with a verbatim-quote gate (Amazon Bedrock Converse API).

Environment
  AWS_REGION         approved region (for example ap-south-1)
  BEDROCK_MODEL_ID   model ID or inference profile available IN that region (no default on purpose)
Usage
  python dpa_review.py --dpa dpa.txt --checklist checklist.json --out review.json
"""
import argparse
import json
import os
import re
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

MAX_CHARS = 120_000  # fail loudly instead of silently truncating a long agreement

SYSTEM = (
    "You are a contract analyst reviewing a data processing agreement for an Indian Data Fiduciary. "
    "Rules: (1) Quote exact text only; never paraphrase inside a quote. (2) If a clause is absent, "
    "answer NOT_FOUND. (3) Report every qualifier: 'except', 'unless', 'to the extent', "
    "'commercially reasonable', 'at its discretion', and any reference to external documents or URLs. "
    "(4) Do not infer compliance from silence. (5) Return JSON only, no prose."
)

PASS1 = """Checklist item: {item}
Return JSON: {{"item": str, "status": "MET|PARTIAL|NOT_FOUND", "clause_ref": str,
"quote": str, "qualifiers": [str], "external_references": [str], "notes": str}}
Agreement text:
<agreement>
{text}
</agreement>"""

PASS2 = """Re-read the agreement for exceptions that weaken the checklist item below. Search the whole
text, including definitions, annexes, order-of-precedence and limitation-of-liability clauses.
Checklist item: {item}
Prior finding: {prior}
Return JSON: {{"item": str, "weakening_clauses": [{{"clause_ref": str, "quote": str, "effect": str}}]}}
Agreement text:
<agreement>
{text}
</agreement>"""


def norm(s):
    return re.sub(r"\s+", " ", s).strip().lower()


def ask(client, model_id, prompt):
    resp = client.converse(
        modelId=model_id,
        system=[{"text": SYSTEM}],
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"maxTokens": 2000, "temperature": 0},
    )
    raw = resp["output"]["message"]["content"][0]["text"]
    fence = "`" * 3  # built at runtime so the script embeds cleanly in Markdown
    raw = re.sub(r"^" + fence + r"(?:json)?|" + fence + r"$", "", raw.strip(), flags=re.M).strip()
    return json.loads(raw)


def verify_quote(quote, text_norm):
    return bool(quote) and norm(quote) in text_norm


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dpa", required=True)
    ap.add_argument("--checklist", required=True, help="JSON list of checklist item strings")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    region, model_id = os.environ.get("AWS_REGION"), os.environ.get("BEDROCK_MODEL_ID")
    if not region or not model_id:
        sys.exit("Set AWS_REGION and BEDROCK_MODEL_ID")
    text = open(args.dpa, encoding="utf-8").read()
    if len(text) > MAX_CHARS:
        sys.exit(f"Agreement is {len(text)} characters; split it by part rather than truncating.")
    items = json.load(open(args.checklist, encoding="utf-8"))
    text_norm = norm(text)

    client = boto3.client("bedrock-runtime", region_name=region)
    results = []
    for item in items:
        try:
            first = ask(client, model_id, PASS1.format(item=item, text=text))
            second = ask(client, model_id, PASS2.format(item=item, prior=json.dumps(first), text=text))
        except (ClientError, BotoCoreError) as exc:
            results.append({"item": item, "status": "ERROR", "notes": str(exc)})
            continue
        except (json.JSONDecodeError, KeyError, IndexError) as exc:
            results.append({"item": item, "status": "ERROR", "notes": f"unparseable model output: {exc}"})
            continue
        first["quote_verified"] = verify_quote(first.get("quote", ""), text_norm)
        for w in second.get("weakening_clauses", []):
            w["quote_verified"] = verify_quote(w.get("quote", ""), text_norm)
        needs_human = (
            first.get("status") != "MET"
            or not first["quote_verified"]
            or bool(first.get("qualifiers"))
            or bool(first.get("external_references"))
            or bool(second.get("weakening_clauses"))
        )
        results.append({**first, "weakening_clauses": second.get("weakening_clauses", []),
                        "human_review_required": needs_human})

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)
    flagged = sum(1 for r in results if r.get("human_review_required") or r.get("status") == "ERROR")
    print(f"Reviewed {len(results)} items; {flagged} need human review -> {args.out}")


if __name__ == "__main__":
    main()
