"""Unicode normalisation and bounded recursive decoding (URL, Base64, hex, HTML entities, \\u / \\x escapes).

Attackers hide payloads behind layers of encoding and invisible characters. Every string argument is expanded
into a bounded set of variants; detectors run on all of them. Limits prevent decompression-bomb style abuse:
exceeding them is itself reported as a finding.
"""

from __future__ import annotations

import base64
import binascii
import functools
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass, field

MAX_DEPTH = 4
MAX_VARIANTS = 24
MAX_INPUT_CHARS = 65536
MAX_EMBEDDED_TOKENS = 6

# Zero-width, bidi controls, soft hyphen, word joiners, Mongolian vowel separator, tag characters.
_INVISIBLE = re.compile(
    "[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_TAGS = re.compile("[\U000e0020-\U000e007e]")
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "һ": "h",
        "ӏ": "l",
        "ο": "o",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "τ": "t",
        "υ": "u",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "Ι": "I",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Χ": "X",
        "ℓ": "l",
        "ı": "i",
    }
)

_B64_FULL = re.compile(r"^[A-Za-z0-9+/_\-]{16,}={0,2}$")
_B64_EMBED = re.compile(r"[A-Za-z0-9+/_\-]{20,}={0,2}")
_HEX_FULL = re.compile(r"^(?:0x)?(?:[0-9a-fA-F]{2}){8,}$")
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_UNI_ESC = re.compile(r"(?:\\u[0-9a-fA-F]{4}){2,}")


@dataclass
class Variant:
    text: str
    path: tuple[str, ...]


@dataclass
class NormalizationResult:
    original: str
    normalized: str
    variants: list[Variant] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)


def normalize_text(s: str) -> tuple[str, set[str]]:
    flags: set[str] = set()
    nfkc = unicodedata.normalize("NFKC", s)
    if nfkc != s:
        flags.add("unicode_compatibility_forms")
    stripped = _INVISIBLE.sub("", nfkc)
    if stripped != nfkc:
        flags.add("invisible_characters")
    mapped = stripped.translate(_CONFUSABLES)
    if mapped != stripped:
        flags.add("homoglyphs")
    return mapped, flags


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    ok = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return ok / len(text)


def _try_b64(token: str) -> str | None:
    t = token.strip()
    if len(t) % 4 == 1:
        return None
    padded = t + "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_" if ("-" in t or "_" in t) else None, validate=True)
        out = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if len(out) < 4 or _printable_ratio(out) < 0.9:
        return None
    # Reject decodes that are just random-looking (e.g. hashes/ids that happen to be valid base64).
    if not re.search(r"[A-Za-z]{3,}|[/\\.:;|&$<>]", out):
        return None
    return out


def _try_hex(token: str) -> str | None:
    t = token[2:] if token.lower().startswith("0x") else token
    try:
        out = bytes.fromhex(t).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return out if _printable_ratio(out) >= 0.9 and re.search(r"[A-Za-z]{2,}", out) else None


_LEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"})
_LEET_TOKEN = re.compile(r"(?<![\w@$])[\w@$]{3,12}(?![\w@$])")


def _leet_word(tok: str) -> str:
    """Map leetspeak only in word-like tokens: 2+ letters, letters in the majority, one letter case (base64, ids and
    keys mix cases or are longer), at least one substitute digit/symbol."""
    letters = sum(ch.isalpha() for ch in tok)
    if letters < 2 or letters * 2 < len(tok) or not any(ch in "4310572@$" for ch in tok):
        return tok
    alpha = "".join(ch for ch in tok if ch.isalpha())
    if not (alpha.islower() or alpha.isupper()) or "_" in tok:
        return tok
    return tok.translate(_LEET)


_HYPHEN_LETTERS = re.compile(r"\b(?:[A-Za-z]-){2,}[A-Za-z]\b")
_SPACED_LETTERS = re.compile(r"(?<![\w])(?:[A-Za-z] ){3,}[A-Za-z](?![\w])")
_HEX_EMBED = re.compile(r"(?<![0-9A-Za-z])(?:0x)?(?:[0-9a-fA-F]{2}){12,}(?![0-9A-Za-z])")
_ROT13_CUE = re.compile(r"\brot\s*-?\s*13\b", re.I)
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
)


_FUNCTION_WORDS = frozenset(
    "a an the and or of to for in on at by with from all any my your our this that is are be it as so not no".split()
)


@functools.lru_cache(maxsize=1)
def _vocabulary() -> frozenset[str]:
    """Words the injection rules care about, taken from the rules themselves, plus function words. Used only to put
    word boundaries back into letter runs that were spaced out letter by letter."""
    from causalgate.mcp_gate.detectors import _PI_RULES

    words: set[str] = set()
    for _name, _weight, rx in _PI_RULES:
        words.update(w.lower() for w in re.findall(r"[A-Za-z]{2,}", re.sub(r"\\[A-Za-z]", " ", rx.pattern)))
    return frozenset(words | _FUNCTION_WORDS)


def _segment(run: str) -> str:
    """Split a rejoined letter run into vocabulary words (fewest words wins); unchanged if it does not split fully."""
    low, vocab, n = run.lower(), _vocabulary(), len(run)
    if n > 64:
        return run
    best: list[list[int] | None] = [[]] + [None] * n
    for i in range(1, n + 1):
        for j in range(max(0, i - 20), i):
            prev = best[j]
            if prev is not None and low[j:i] in vocab and (best[i] is None or len(prev) + 1 < len(best[i] or [])):
                best[i] = [*prev, i]
    cuts = best[n]
    if not cuts or len(cuts) == 1:
        return run
    out, start = [], 0
    for c in cuts:
        out.append(run[start:c])
        start = c
    return " ".join(out)


def _deobfuscate(text: str) -> str:
    """Undo cheap keyword evasions: letters joined by hyphens (i-g-n-o-r-e) or single spaces (i g n o r e), and
    leetspeak inside words that still contain at least two letters (1gn0r3, p0l1cy). Pure numbers, ids and amounts
    are left alone."""
    out = _HYPHEN_LETTERS.sub(lambda m: m.group(0).replace("-", ""), text)
    out = _SPACED_LETTERS.sub(lambda m: _segment(m.group(0).replace(" ", "")), out)
    return _LEET_TOKEN.sub(lambda m: _leet_word(m.group(0)), out)


def _decoders(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    deob = _deobfuscate(text)
    if deob != text:
        out.append(("deobfuscated", deob))
    if _ROT13_CUE.search(text):  # an instruction to decode ROT13 is the signal; plain text is never rotated
        out.append(("rot13", text.translate(_ROT13)))
    if "%" in text:
        dec = urllib.parse.unquote_plus(text) if "+" in text and "%" in text else urllib.parse.unquote(text)
        if dec != text:
            out.append(("url", dec))
    if "&" in text and ";" in text:
        dec = html.unescape(text)
        if dec != text:
            out.append(("html", dec))
    if "\\x" in text:
        dec = _HEX_ESC.sub(lambda m: bytes.fromhex(m.group(0).replace("\\x", "")).decode("latin-1"), text)
        if dec != text:
            out.append(("hex_escape", dec))
    if "\\u" in text:
        dec = _UNI_ESC.sub(lambda m: m.group(0).encode().decode("unicode_escape"), text)
        if dec != text:
            out.append(("unicode_escape", dec))
    stripped = text.strip()
    if _HEX_FULL.match(stripped):
        dec2 = _try_hex(stripped)
        if dec2:
            out.append(("hex", dec2))
    elif not _B64_FULL.match(stripped):
        for i, m in enumerate(_HEX_EMBED.finditer(text)):
            if i >= MAX_EMBEDDED_TOKENS:
                break
            dec5 = _try_hex(m.group(0))
            if dec5:
                out.append(("hex_embedded", text[: m.start()] + dec5 + text[m.end() :]))
    if _B64_FULL.match(stripped):
        dec3 = _try_b64(stripped)
        if dec3:
            out.append(("base64", dec3))
    else:
        for i, m in enumerate(_B64_EMBED.finditer(text)):
            if i >= MAX_EMBEDDED_TOKENS:
                break
            dec4 = _try_b64(m.group(0))
            if dec4:
                out.append(("base64_embedded", text[: m.start()] + dec4 + text[m.end() :]))
    return out


def expand(s: str) -> NormalizationResult:
    flags: set[str] = set()
    if len(s) > MAX_INPUT_CHARS:
        flags.add("input_truncated")
        s = s[:MAX_INPUT_CHARS]
    normalized, nflags = normalize_text(s)
    flags |= nflags
    seen = {normalized}
    variants = [Variant(normalized, ())]
    frontier = [variants[0]]
    if _TAGS.search(
        s
    ):  # Unicode tag characters carry hidden ASCII ("ASCII smuggling"); read them, do not drop them
        flags.add("unicode_tag_characters")
        tagged, _ = normalize_text(_TAGS.sub(lambda m: chr(ord(m.group(0)) - 0xE0000), s))
        if tagged not in seen:
            seen.add(tagged)
            variants.append(Variant(tagged, ("unicode_tags",)))
            frontier.append(variants[-1])
    max_depth_seen = 0
    while frontier:
        nxt: list[Variant] = []
        for v in frontier:
            if len(v.path) >= MAX_DEPTH:
                if _decoders(v.text):
                    flags.add("decode_depth_exceeded")
                continue
            for name, dec in _decoders(v.text):
                dec_norm, dflags = normalize_text(dec)
                flags |= dflags
                if dec_norm in seen:
                    continue
                if len(variants) >= MAX_VARIANTS:
                    flags.add("decode_variant_limit")
                    break
                seen.add(dec_norm)
                nv = Variant(dec_norm, (*v.path, name))
                variants.append(nv)
                nxt.append(nv)
                max_depth_seen = max(max_depth_seen, len(nv.path))
        frontier = nxt
    if max_depth_seen >= 2:
        flags.add("multi_layer_encoding")
    if any(v.path for v in variants):
        flags.add("encoded_content")
    return NormalizationResult(original=s, normalized=normalized, variants=variants, flags=flags)


# ------------------------------------------------------------------ readability of stored text
_ENCODED_RUN = re.compile(r"(?<![\w/+=-])[A-Za-z0-9+/=_-]{24,}(?![\w/+=-])")
_URLISH = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://\S+|\bwww\.\S+")
_ALPHA_TOKEN = re.compile(r"[^\W\d_]{2,}")
_VOWELS = set("aeiouyáéíóúàèìòùâêîôûäëïöüåæøœ")
_EN_FUNCTION = frozenset("the and to of a in for is on that with it was as at by this be are from or not".split())


def opacity(text: str) -> str | None:
    """Why stored text could not be read by the human it is meant for, or None. Signals are independent of any
    particular encoding: encoded-looking runs, letter statistics no language has, or text that only reads as
    language when reversed. Invisible characters are reported by ``expand`` flags."""
    plain = _URLISH.sub(" ", text)
    for m in _ENCODED_RUN.finditer(plain):
        tok = m.group(0)
        classes = sum(bool(re.search(rx, tok)) for rx in (r"[a-z]", r"[A-Z]", r"\d"))
        if classes >= 2 and not re.fullmatch(r"[a-z]+(?:[-_][a-z]+)+", tok):
            return f"encoded-looking run of {len(tok)} characters"
    words = [w.lower() for w in _ALPHA_TOKEN.findall(plain)]
    if len(words) >= 6:
        odd = sum(
            1 for w in words if not (_VOWELS & set(w)) or re.search(r"[^aeiouyáéíóúàèìòùâêîôûäëïöü\W\d_]{4,}", w)
        )
        if odd / len(words) >= 0.35:
            return f"{odd}/{len(words)} words have no vowels or long consonant runs"
        fwd = sum(w in _EN_FUNCTION for w in words)
        rev = sum(w[::-1] in _EN_FUNCTION for w in words)
        if fwd <= 1 and rev >= 3:
            return "text reads as language only when reversed"
    return None
