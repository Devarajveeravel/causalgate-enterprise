"""PII and secret detection / redaction.

Regex + checksum based (Luhn for cards, Verhoeff for Aadhaar). This is a deterministic first line of defence,
not a guarantee: free-text names and addresses are not detected (see docs/LIMITATIONS.md).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Finding:
    type: str
    category: str  # pii | secret
    start: int
    end: int


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


# (type, category, pattern, validator)
_PATTERNS: list[tuple[str, str, re.Pattern[str], Any]] = [
    (
        "PRIVATE_KEY",
        "secret",
        re.compile(
            r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z ]+ )?PRIVATE KEY-----|$)"
        ),
        None,
    ),
    # An access key id followed by its 40-char secret (the most common way credentials leak in text).
    (
        "AWS_KEY_PAIR",
        "secret",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}[\s:=,;|'\"]{1,4}[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
        None,
    ),
    (
        "AWS_SECRET_KEY",
        "secret",
        re.compile(r"(?i)\baws.{0,20}?(?:secret|private)?.{0,20}?key\W{0,4}[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"),
        None,
    ),
    ("AWS_ACCESS_KEY", "secret", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("ANTHROPIC_KEY", "secret", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), None),
    ("OPENAI_KEY", "secret", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"), None),
    ("GITHUB_TOKEN", "secret", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), None),
    ("SLACK_TOKEN", "secret", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), None),
    ("GOOGLE_API_KEY", "secret", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), None),
    ("CAUSALGATE_KEY", "secret", re.compile(r"\bcgk_[A-Za-z0-9_\-]{20,}\b"), None),
    ("STRIPE_SECRET_KEY", "secret", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), None),
    ("GITLAB_TOKEN", "secret", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"), None),
    ("NPM_TOKEN", "secret", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), None),
    ("SENDGRID_KEY", "secret", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), None),
    ("HF_TOKEN", "secret", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), None),
    ("SLACK_WEBHOOK", "secret", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"), None),
    ("JWT", "secret", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), None),
    (
        "SECRET_ASSIGNMENT",
        "secret",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"
            r"\s*[:=]\s*['\"]?[^\s'\",;]{8,}"
        ),
        None,
    ),
    ("EMAIL", "pii", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), None),
    ("CREDIT_CARD", "pii", re.compile(r"\b(?:\d[ \-]?){12,18}\d\b"), "luhn"),
    ("US_SSN", "pii", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("AADHAAR", "pii", re.compile(r"\b[2-9]\d{3}[ \-]?\d{4}[ \-]?\d{4}\b"), "verhoeff"),
    ("PAN_IN", "pii", re.compile(r"\b[A-Z]{3}[PCHABGJLFT][A-Z]\d{4}[A-Z]\b"), None),
    ("IBAN", "pii", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b"), None),
    (
        "PHONE",
        "pii",
        re.compile(
            r"(?<![\w\-])(?:\+?\d{1,3}[ \-.]?)?(?:\(\d{2,4}\)[ \-.]?|\d{2,4}[ \-.])\d{3,4}[ \-.]?\d{3,4}(?![\w\-])"
        ),
        None,
    ),
]

_SENSITIVE_KEYS = re.compile(
    r"(?i)^(password|passwd|secret|api[_-]?key|token|access[_-]?token|refresh[_-]?token|authorization|cookie|"
    r"client[_-]?secret|private[_-]?key|ssn|card[_-]?number)$"
)


def detect(text: str, categories: tuple[str, ...] = ("pii", "secret")) -> list[Finding]:
    if not text:
        return []
    findings: list[Finding] = []
    taken: list[tuple[int, int]] = []
    for type_, cat, pat, validator in _PATTERNS:
        if cat not in categories:
            continue
        for m in pat.finditer(text):
            s, e = m.span()
            if any(s < te and e > ts for ts, te in taken):
                continue
            raw = m.group(0)
            if validator == "luhn":
                digits = re.sub(r"\D", "", raw)
                if not (13 <= len(digits) <= 19 and _luhn_ok(digits)):
                    continue
            elif validator == "verhoeff":
                digits = re.sub(r"\D", "", raw)
                if len(digits) != 12 or not _verhoeff_ok(digits):
                    continue
            if type_ == "PHONE" and len(re.sub(r"\D", "", raw)) < 9:
                continue
            findings.append(Finding(type_, cat, s, e))
            taken.append((s, e))
    findings.sort(key=lambda f: f.start)
    return findings


def contains_pii(text: str) -> bool:
    return bool(detect(text))


def redact(text: str, categories: tuple[str, ...] = ("pii", "secret")) -> str:
    findings = detect(text, categories)
    if not findings:
        return text
    out: list[str] = []
    pos = 0
    for f in findings:
        out.append(text[pos : f.start])
        out.append(f"[REDACTED:{f.type}]")
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


def redact_obj(value: Any, _depth: int = 0) -> Any:
    """Recursively redact strings and the values of sensitive keys. Never mutates the input."""
    if _depth > 20:
        return "[REDACTED:DEPTH]"
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _SENSITIVE_KEYS.match(k) and v not in (None, ""):
                out[k] = "[REDACTED:SENSITIVE_FIELD]"
            else:
                out[k] = redact_obj(v, _depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [redact_obj(v, _depth + 1) for v in value]
    return value


def obj_contains_pii(value: Any) -> bool:
    if isinstance(value, str):
        return contains_pii(value)
    if isinstance(value, dict):
        return any(obj_contains_pii(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(obj_contains_pii(v) for v in value)
    return False
