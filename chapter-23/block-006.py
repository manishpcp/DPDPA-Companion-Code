#!/usr/bin/env python3
"""Pre-model PII redaction for Indian identifiers. Never logs raw values."""
import argparse
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sys
import unicodedata
from dataclasses import dataclass

import boto3
from botocore.exceptions import BotoCoreError, ClientError

LOG = logging.getLogger("pii_redactor")


class RedactionError(Exception):
    """Expected, user-fixable failure (for example a missing key)."""


# ---------------- checksums ----------------
_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_make(body: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(body)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return body + str(_INV[c])


def luhn_valid(num: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(num)):
        n = int(ch)
        if i % 2 == 1:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def luhn_make(body: str) -> str:
    for d in range(10):
        if luhn_valid(body + str(d)):
            return body + str(d)
    raise RedactionError("unreachable")


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


# ---------------- normalisation ----------------
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)


def normalise(text: str) -> str:
    """NFKC, strip zero-width characters, map any Unicode decimal digit (Devanagari, Bengali, Tamil...) to ASCII."""
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    out = []
    for ch in text:
        if not ch.isascii() and ch.isdigit():
            try:
                out.append(str(unicodedata.digit(ch)))
                continue
            except ValueError:
                pass
        out.append(ch)
    return "".join(out)


# ---------------- patterns ----------------
_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "shunya", "ek", "do",
          "teen", "char", "paanch", "panch", "chhe", "chha", "saat", "aath", "nau", "à¤¶à¥‚à¤¨à¥à¤¯", "à¤à¤•", "à¤¦à¥‹", "à¤¤à¥€à¤¨",
          "à¤šà¤¾à¤°", "à¤ªà¤¾à¤‚à¤š", "à¤ªà¤¾à¤à¤š", "à¤›à¤¹", "à¤›à¤ƒ", "à¤¸à¤¾à¤¤", "à¤†à¤ ", "à¤¨à¥Œ"]
_W = "(?:" + "|".join(sorted(_WORDS, key=len, reverse=True)) + ")"
SPELLED = re.compile(rf"(?<![A-Za-z])(?:{_W}[\s,\-]+){{7,}}{_W}(?![A-Za-z])", re.I)


@dataclass(frozen=True)
class Pattern:
    kind: str
    regex: re.Pattern
    validator: object  # callable or None
    priority: int      # lower wins on overlap


PATTERNS = [
    Pattern("AWSKEY", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"), None, 1),
    Pattern("CARD", re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"), lambda s: 13 <= len(_digits(s)) <= 19 and luhn_valid(_digits(s)), 2),
    Pattern("AADHAAR", re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"), lambda s: verhoeff_valid(_digits(s)), 3),
    Pattern("GSTIN", re.compile(r"(?<![A-Za-z0-9])\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z](?![A-Za-z0-9])", re.I), None, 4),
    Pattern("PAN", re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9])", re.I), None, 5),
    Pattern("EPIC", re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}\d{7}(?![A-Za-z0-9])", re.I), None, 6),
    Pattern("IFSC", re.compile(r"(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])", re.I), None, 7),
    Pattern("EMAIL", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+"), None, 8),
    Pattern("UPI", re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._\-]{2,64}@[A-Za-z][A-Za-z0-9]{2,30}(?![A-Za-z0-9.])"), None, 9),
    Pattern("PHONE", re.compile(r"(?<!\d)(?:\+?91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)"), None, 10),
    Pattern("VEHICLE", re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}[ -]?\d{1,2}[ -]?[A-Z]{1,3}[ -]?\d{4}(?![A-Za-z0-9])", re.I), None, 11),
    Pattern("ACCOUNT", re.compile(r"(?i)(?:a/c|account)(?:\s*(?:no\.?|number|#))?\s*[:\-]?\s*(\d{9,18})"), None, 12),
    Pattern("SPELLED", SPELLED, None, 13),
]
COMPREHEND_TYPES = {"NAME", "ADDRESS", "PASSWORD", "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "BANK_ACCOUNT_NUMBER", "CREDIT_DEBIT_NUMBER"}


@dataclass
class Result:
    text: str
    findings: dict
    vault: dict


def _load_key() -> bytes:
    key = os.environ.get("PII_HMAC_KEY")
    if key:
        return key.encode()
    secret_id = os.environ.get("PII_HMAC_SECRET_ID")
    if secret_id:
        try:
            sm = boto3.client("secretsmanager", region_name=os.environ["AWS_REGION"])
            return sm.get_secret_value(SecretId=secret_id)["SecretString"].encode()
        except (KeyError, ClientError, BotoCoreError) as err:
            raise RedactionError(f"Cannot read HMAC key from Secrets Manager: {type(err).__name__}") from err
    raise RedactionError("Set PII_HMAC_SECRET_ID (preferred) or PII_HMAC_KEY (local testing only).")


class Redactor:
    def __init__(self, key: bytes, scope: str, use_comprehend: bool = False,
                 region: str = None, min_score: float = 0.85, keep_vault: bool = False):
        self.key, self.scope = key, scope
        self.use_comprehend, self.min_score, self.keep_vault = use_comprehend, min_score, keep_vault
        self.region = region or os.environ.get("AWS_REGION")

    def _token(self, kind: str, value: str) -> str:
        mac = hmac.new(self.key, f"{self.scope}|{kind}|{value.lower()}".encode(), hashlib.sha256).hexdigest()
        return f"<{kind}_{mac[:8]}>"

    def scan(self, text: str):
        """Return non-overlapping (start, end, kind) spans for normalised text."""
        cands = []
        for p in PATTERNS:
            for m in p.regex.finditer(text):
                span = m.span(1) if p.regex.groups else m.span()
                if p.validator and not p.validator(text[span[0]:span[1]]):
                    continue
                cands.append((span[0], span[1], p.kind, p.priority))
        if self.use_comprehend:
            cands.extend(self._comprehend(text))
        accepted = []
        for s, e, k, pr in sorted(cands, key=lambda c: (c[3], -(c[1] - c[0]))):
            if all(e <= a[0] or s >= a[1] for a in accepted):
                accepted.append((s, e, k, pr))
        return sorted((s, e, k) for s, e, k, _ in accepted)

    def _comprehend(self, text: str):
        out = []
        try:
            client = boto3.client("comprehend", region_name=self.region)
            for off in range(0, len(text), 4000):
                resp = client.detect_pii_entities(Text=text[off:off + 4000], LanguageCode="en")
                for ent in resp.get("Entities", []):
                    if ent["Type"] in COMPREHEND_TYPES and ent["Score"] >= self.min_score:
                        out.append((off + ent["BeginOffset"], off + ent["EndOffset"], "C_" + ent["Type"], 14))
        except (ClientError, BotoCoreError) as err:
            # Fail closed on the AWS layer only if the caller demands it; regex layer still applies.
            LOG.error("Comprehend unavailable (%s); continuing with pattern layer only", type(err).__name__)
            if os.environ.get("PII_FAIL_CLOSED") == "1":
                raise RedactionError("Comprehend required but unavailable (PII_FAIL_CLOSED=1)") from err
        return out

    def redact(self, raw: str) -> Result:
        text = normalise(raw)
        findings, vault, pieces, cursor = {}, {}, [], 0
        for s, e, kind in self.scan(text):
            token = self._token(kind, text[s:e])
            pieces.append(text[cursor:s])
            pieces.append(token)
            cursor = e
            findings[kind] = findings.get(kind, 0) + 1
            if self.keep_vault:
                vault[token] = text[s:e]  # in-memory only; never serialise or log
        pieces.append(text[cursor:])
        return Result("".join(pieces), findings, vault)


def selftest() -> int:
    rnd = secrets.SystemRandom()
    base = str(rnd.randint(2, 9)) + "".join(str(rnd.randint(0, 9)) for _ in range(10))
    aadhaar = verhoeff_make(base)
    spaced = f"{aadhaar[:4]} {aadhaar[4:8]} {aadhaar[8:]}"
    dev = aadhaar.translate(str.maketrans("0123456789", "à¥¦à¥§à¥¨à¥©à¥ªà¥«à¥¬à¥­à¥®à¥¯"))
    zw = aadhaar[:6] + "\u200b" + aadhaar[6:]
    card = luhn_make("4" + "".join(str(rnd.randint(0, 9)) for _ in range(14)))
    pan, phone, upi, mail, acct = "ABCPE1234F", "9876543210", "ravi.k@okaxis", "a.b@example.com", "123456789012"
    spelled = "nine eight seven six five four three two one zero"
    text = (f"Aadhaar {spaced}; devanagari {dev}; hidden {zw}; card {card}; PAN {pan}; phone +91 {phone[:5]} {phone[5:]}; "
            f"upi {upi}; mail {mail}; a/c no {acct}; said {spelled}.")
    red = Redactor(secrets.token_bytes(32), scope="selftest")
    result = red.redact(text)
    leaks = [v for v in (aadhaar, spaced, dev, card, pan, phone, upi, mail, acct, spelled) if v in result.text]
    print(json.dumps({"findings": result.findings, "leaks": len(leaks)}))
    if leaks or not result.findings:
        print("SELFTEST FAILED", file=sys.stderr)
        return 1
    print("SELFTEST PASSED")
    return 0


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("redact")
    r.add_argument("--file", help="Input file (default stdin)")
    r.add_argument("--scope", default=os.environ.get("PII_TOKEN_SCOPE", "default"), help="Token scope, e.g. a ticket id")
    r.add_argument("--comprehend", action="store_true")
    sub.add_parser("selftest")
    args = ap.parse_args()
    try:
        if args.cmd == "selftest":
            return selftest()
        raw = open(args.file, encoding="utf-8").read() if args.file else sys.stdin.read()
        res = Redactor(_load_key(), args.scope, use_comprehend=args.comprehend).redact(raw)
        print(json.dumps({"redacted": res.text, "findings": res.findings}, ensure_ascii=False))
        return 0
    except RedactionError as err:
        LOG.error("%s", err)
        return 1
    except OSError as err:
        LOG.error("I/O error: %s", err.strerror)
        return 1


if __name__ == "__main__":
    sys.exit(main())
