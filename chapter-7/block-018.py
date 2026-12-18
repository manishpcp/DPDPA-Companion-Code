#!/usr/bin/env python3
"""Draft a translation of a notice, back-translate it independently, and compare.

Usage: python translate_notice.py NOTICE_EN.json LANG_CODE "LANGUAGE NAME" GLOSSARY.json OUTDIR
Env:   BEDROCK_MODEL_ID (required), AWS_REGION
The output is always marked DRAFT_PENDING_REVIEW. Nothing here approves or publishes a notice.
Prompt texts are read from prompt_b.txt, prompt_c.txt and prompt_d.txt (see Section 7.2).
"""
import json
import os
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import BotoCoreError, ClientError

TRANSLATABLE_LAYER1 = ["heading", "purpose", "data_items", "goods_services",
                       "how_to_withdraw", "how_to_exercise_rights", "how_to_complain"]
TRANSLATABLE_LAYER2 = ["recipient_categories", "retention"]


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def extract_json(text):
    try:
        return json.loads(text[text.index("{"): text.rindex("}") + 1])
    except ValueError as err:
        raise RuntimeError(f"Model did not return JSON: {text[:200]!r}") from err


def call_model(client, model_id, prompt):
    try:
        resp = client.converse(
            modelId=model_id,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 3000, "temperature": 0.0},
        )
    except (ClientError, BotoCoreError) as err:
        raise RuntimeError(f"Bedrock call failed: {err}") from err
    return "".join(b.get("text", "") for b in resp["output"]["message"]["content"])


def translatable_view(notice):
    return {
        "layer1": {k: notice["layer1"][k] for k in TRANSLATABLE_LAYER1 if k in notice["layer1"]},
        "layer2": {k: notice["layer2"][k] for k in TRANSLATABLE_LAYER2 if k in notice["layer2"]},
    }


def main():
    if len(sys.argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    notice_path, lang, lang_name, glossary_path, outdir = sys.argv[1:]
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    if not model_id:
        print("Set BEDROCK_MODEL_ID in the environment.", file=sys.stderr)
        return 2

    try:
        notice = json.loads(read(notice_path))
        glossary = json.loads(read(glossary_path))
        prompt_b, prompt_c, prompt_d = read("prompt_b.txt"), read("prompt_c.txt"), read("prompt_d.txt")
    except (OSError, json.JSONDecodeError) as err:
        print(f"Input error: {err}", file=sys.stderr)
        return 2

    client = boto3.client("bedrock-runtime")
    source = translatable_view(notice)

    try:
        # 1. Translate
        pb = (prompt_b.replace("{TARGET_LANGUAGE}", lang_name)
                      .replace("{GLOSSARY_JSON}", json.dumps(glossary, ensure_ascii=False))
                      .replace("{NOTICE_JSON}", json.dumps(source, ensure_ascii=False)))
        translated = extract_json(call_model(client, model_id, pb))

        # 2. Back-translate WITHOUT showing the original English
        pc = (prompt_c.replace("{SOURCE_LANGUAGE}", lang_name)
                      .replace("{TRANSLATED_JSON}", json.dumps(translated, ensure_ascii=False)))
        back = extract_json(call_model(client, model_id, pc))

        # 3. Compare
        pd = (prompt_d + "\n\nORIGINAL:\n" + json.dumps(source, ensure_ascii=False)
              + "\n\nBACK_TRANSLATION:\n" + json.dumps(back, ensure_ascii=False))
        comparison = extract_json(call_model(client, model_id, pd))
    except RuntimeError as err:
        print(str(err), file=sys.stderr)
        return 3

    # Structural checks the model cannot be trusted with
    structural = []
    for section in ("layer1", "layer2"):
        for key, value in source[section].items():
            if isinstance(value, list) and len(translated[section].get(key, [])) != len(value):
                structural.append(f"{section}.{key}: item count changed")

    draft = json.loads(json.dumps(notice))
    draft["lang"] = lang
    draft["version"] = f"{notice['version'].split('.')[0]}.{lang}.v0-draft"
    for section in ("layer1", "layer2"):
        draft[section].update(translated.get(section, {}))

    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, f"draft.{lang}.json"), "w", encoding="utf-8") as fh:
        json.dump({"status": "DRAFT_PENDING_REVIEW", "notice": draft}, fh, ensure_ascii=False, indent=2)
    with open(os.path.join(outdir, f"review.{lang}.json"), "w", encoding="utf-8") as fh:
        json.dump({
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "status": "DRAFT_PENDING_REVIEW",
            "model_overall": comparison.get("overall"),
            "findings": comparison.get("findings", []),
            "structural_problems": structural,
            "back_translation": back,
            "required_signoffs": {"native_reviewer": None, "legal": None, "dpo": None},
        }, fh, ensure_ascii=False, indent=2)

    flagged = bool(structural) or comparison.get("overall") != "CLEAN"
    print(f"Draft written. Review required. Flags raised: {flagged}")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
