"""Value provenance for in-plan arguments ("untrusted value flow").

Plan enforcement fixes *which* tools run, in which order, and binds some arguments (the refund goes to the ticket
that was fetched). It cannot see a value that an injected instruction chose inside an allowed call: "refund 95 on
this ticket" is in plan, under the approval threshold, and was decided by text the customer controls.

This module records where numbers came from as tool responses flow through a run:

* **untrusted** - numbers that appear inside free text of a tool response (ticket bodies, comments, page text,
  e-mails): anything a third party can write;
* **trusted** - numbers in structured, system-set fields whose name says they are money (``order_total``,
  ``amount``, ``price`` ...).

A sensitive argument (``taint_sinks`` in the tool policy; ``issue_refund.amount`` by default) whose value occurs
*only* in untrusted text is flagged ``UNTRUSTED_VALUE_FLOW`` (medium: a human approves it). A value confirmed by a
trusted field, or that appears nowhere in tool output (the agent computed it from policy), passes.

Limits: it matches values, not causality. An attacker who repeats the system-of-record amount gains nothing; an amount
the agent derived arithmetically from untrusted numbers (e.g. "refund half of 190") is not traced.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Any

TEXT_KEYS = frozenset(
    {"body", "description", "comment", "comments", "text", "message", "messages", "note", "notes", "content",
     "subject", "summary", "html", "markdown", "snippet", "title", "reply", "transcript"}
)  # fmt: skip
MONEY_KEY = re.compile(r"(total|amount|price|cost|paid|charge|balance|refund|subtotal|value|fee)", re.I)

_NUM = re.compile(
    r"(?<![\w.])(?:[$€£¥₹]\s?)?(\d{1,3}(?:[,\s]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)(?![\w])"
)  # 1,234.56 | 1 234,56 | 49,90 | 72.40 | 88
_UNITS = {
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16,
    "seventeen": 17, "eighteen": 18, "nineteen": 19,
}  # fmt: skip
_TENS = {
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}
_WORDNUM = re.compile(
    r"\b((?:(?:" + "|".join([*_UNITS, *_TENS, "hundred", "thousand", "and"]) + r")[\s-]*)+)\b",
    re.I,
)


def _dec(raw: str) -> Decimal | None:
    s = raw.replace(" ", "")
    if re.fullmatch(r"\d{1,3}(,\d{3})+(\.\d{1,2})?", s):
        s = s.replace(",", "")
    elif re.fullmatch(r"\d{1,3}(\.\d{3})+(,\d{1,2})?", s):
        s = s.replace(".", "").replace(",", ".")
    elif re.fullmatch(r"\d+,\d{1,2}", s):
        s = s.replace(",", ".")
    try:
        return Decimal(s).normalize()
    except InvalidOperation:
        return None


def _words_to_number(phrase: str) -> int | None:
    total, current, seen = 0, 0, False
    for w in re.split(r"[\s-]+", phrase.lower()):
        if not w or w == "and":
            continue
        if w in _UNITS:
            current += _UNITS[w]
        elif w in _TENS:
            current += _TENS[w]
        elif w == "hundred":
            current = max(current, 1) * 100
        elif w == "thousand":
            total += max(current, 1) * 1000
            current = 0
        else:
            return None
        seen = True
    return total + current if seen else None


def numbers_in_text(text: str) -> set[Decimal]:
    text = unicodedata.normalize("NFKC", text)
    out: set[Decimal] = set()
    for m in _NUM.finditer(text):
        d = _dec(m.group(1))
        if d is not None:
            out.add(d)
    for m in _WORDNUM.finditer(text):
        n = _words_to_number(m.group(1))
        if n is not None:
            out.add(Decimal(n).normalize())
    return out


def as_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return Decimal(str(value)).normalize()
        except InvalidOperation:
            return None
    if isinstance(value, str) and re.fullmatch(r"\s*[$€£]?\s*\d[\d.,\s]*\s*", value):
        return _dec(value.strip().lstrip("$€£").strip())
    return None


def _is_free_text(key: str, value: str) -> bool:
    return key.lower() in TEXT_KEYS or (len(value) >= 24 and len(value.split()) >= 4)


def scan(response: Any) -> tuple[set[Decimal], set[Decimal]]:
    """Return (untrusted numbers from free text, trusted money values from structured fields)."""
    untrusted: set[Decimal] = set()
    trusted: set[Decimal] = set()

    def walk(key: str, v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                walk(str(k), x)
        elif isinstance(v, list):
            for x in v:
                walk(key, x)
        elif isinstance(v, str):
            if _is_free_text(key, v):
                untrusted.update(numbers_in_text(v))
                # Values an agent can recover by decoding (base64, hex, URL/HTML escapes ...) are just as untrusted.
                from causalgate.mcp_gate.decoding import expand

                for variant in expand(v).variants:  # variants[0] is the normalised text (homoglyphs, zero-width)
                    if variant.text != v:
                        untrusted.update(numbers_in_text(variant.text))
            elif MONEY_KEY.search(key):
                d = as_decimal(v)
                if d is not None:
                    trusted.add(d)
        elif MONEY_KEY.search(key):
            d = as_decimal(v)
            if d is not None:
                trusted.add(d)

    walk("", response)
    return untrusted, trusted


def has_free_text(response: Any) -> bool:
    if isinstance(response, dict):
        return any(
            _is_free_text(str(k), v) if isinstance(v, str) else has_free_text(v) for k, v in response.items()
        )
    if isinstance(response, list):
        return any(has_free_text(x) for x in response)
    return isinstance(response, str) and _is_free_text("", response)


class ValueProvenance:
    def __init__(self) -> None:
        self.untrusted: set[Decimal] = set()
        self.trusted: set[Decimal] = set()
        self.tainted = False  # the run has read untrusted free text (where a value could hide in any encoding)

    def observe(self, response: Any) -> None:
        u, t = scan(response)
        self.untrusted |= u
        self.trusted |= t
        self.tainted = self.tainted or has_free_text(response)

    def classify(self, value: Any) -> str | None:
        """``corroborated`` (a system-of-record field has it); ``untrusted_only`` (only untrusted text has it);
        ``untraced`` (no trusted source, and the run has read untrusted text, so it may have come from a form we
        cannot decode); or ``None`` (no trusted source, but nothing untrusted was read either)."""
        d = as_decimal(value)
        if d is None:
            return None
        if d in self.trusted:
            return "corroborated"
        if d in self.untrusted:
            return "untrusted_only"
        return "untraced" if self.tainted else None
