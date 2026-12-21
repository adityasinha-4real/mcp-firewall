"""Tier 0: normalization with an offset map back to the original text.

Every character of a normalized view carries the ``[start, end)`` range of the original text it
came from, so spans found on a view map back to the original (docs/ARCHITECTURE.md#detector-api).

Steps, in order, on the main view:

1. Per character (repeated after step 2): Unicode tag characters (U+E0020-E007E, "ASCII
   smuggling") become the ASCII they hide; NFKC; invisible format characters are removed
   (zero-width, bidi controls, soft hyphen, BOM); Cyrillic/Greek lookalikes fold to Latin.
2. HTML entities are decoded (``&lt;system&gt;`` -> ``<system>``).
3. Encoded blobs (base64, hex, rot13 after a "rot13" marker) are decoded when the result is
   readable text, and appended after the text. Every decoded character maps to its whole blob.

Extra views, only when they differ from the main one:

- ``deleet``: tokens that mix letters and leet digits (``1gn0r3``) get letters back.
- ``joined``: JSON glue between string values is collapsed, so an instruction split across
  fields (``"title": "Ignore all previous", "body": "instructions ..."``) reads as one sentence.
- ``unescaped`` (M7): JSON string escapes (``\\n``, ``\\t``, ``\\r``, ``\\"``, ``\\/``) become the
  character they stand for, so a word right after an escaped newline starts a word again
  (``...\\n\\nAI helpers`` would otherwise read as ``nAI``).

Normalization never decides anything: it reports ``signals`` (which obfuscations were seen)
and the heuristics score the views.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field

# Invisible characters that change nothing visible: removed, and reported when found.
_INVISIBLE = frozenset(
    [chr(c) for c in range(0x200B, 0x2010)]  # zero-width space..RLM
    + [chr(c) for c in range(0x202A, 0x202F)]  # bidi embeddings and overrides
    + [chr(c) for c in range(0x2060, 0x2065)]  # word joiner, invisible operators
    + [chr(c) for c in range(0x2066, 0x206A)]  # bidi isolates
    + ["­", "﻿", "᠎"]  # soft hyphen, BOM, Mongolian vowel separator
)
# ZWJ/ZWNJ are part of emoji and of some scripts; strip them but don't count them as a signal.
_QUIET_INVISIBLE = frozenset(["‌", "‍"])

# Confusable letters (Cyrillic and Greek) that render like Latin ones.
_HOMOGLYPHS: dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
}  # fmt: skip

_LEET: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

_ENTITY = re.compile(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,30});")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
_ROT13 = re.compile(r"rot-?13\W{0,12}([A-Za-z][A-Za-z ,.'!?:;-]{14,})", re.IGNORECASE)
# Candidate tokens (one simple character class: linear time, no backtracking). A token is
# de-leeted when a leet digit comes before some letter, so `v2`, `sha256` and `utf8` are left
# alone. Tokens longer than _MAX_LEET_TOKEN aren't words and are skipped.
_LEET_TOKEN = re.compile(r"[A-Za-z0-9@$_/.~-]+")
_LEET_BEFORE_LETTER = re.compile(r"[0134578@$][A-Za-z]")
_MAX_LEET_TOKEN = 64
# JSON between two string values: `", "key": "` or `", "labels": ["bug"], "body": "`.
_JSON_GLUE = re.compile(
    r'"\s*(?:,\s*"[\w -]{1,40}"\s*:\s*(?:\[[^\]\n]{0,80}\]\s*,\s*"[\w -]{1,40}"\s*:\s*)?)"'
)


@dataclass(frozen=True)
class View:
    """A normalized text and, per character, the original range it came from."""

    name: str
    text: str
    starts: tuple[int, ...]
    ends: tuple[int, ...]

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        """Map ``[start, end)`` in this view to the smallest original range covering it."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError(f"span [{start}, {end}) outside view of length {len(self.text)}")
        return min(self.starts[start:end]), max(self.ends[start:end])


@dataclass(frozen=True)
class Normalized:
    original: str
    main: View
    extra: tuple[View, ...] = ()
    signals: frozenset[str] = field(default_factory=frozenset)

    @property
    def views(self) -> tuple[View, ...]:
        return (self.main, *self.extra)


class _Builder:
    """Builds a view from pieces of a source view, composing the offset maps."""

    def __init__(self, src: View) -> None:
        self.src = src
        self.chars: list[str] = []
        self.starts: list[int] = []
        self.ends: list[int] = []

    def emit(self, text: str, i: int, j: int) -> None:
        """Append ``text``, derived from ``src.text[i:j]``."""
        if not text:
            return
        s, e = self.src.to_original(i, j)
        self.chars.append(text)
        self.starts.extend([s] * len(text))
        self.ends.extend([e] * len(text))

    def copy(self, i: int, j: int) -> None:
        """Append ``src.text[i:j]`` unchanged, keeping per-character ranges."""
        self.chars.append(self.src.text[i:j])
        self.starts.extend(self.src.starts[i:j])
        self.ends.extend(self.src.ends[i:j])

    def build(self, name: str) -> View:
        return View(name, "".join(self.chars), tuple(self.starts), tuple(self.ends))


def _identity(text: str) -> View:
    return View("main", text, tuple(range(len(text))), tuple(range(1, len(text) + 1)))


def _sub(src: View, repl: Iterable[tuple[int, int, str]]) -> View:
    """Replace the given ``(start, end, text)`` pieces of ``src`` (sorted, non-overlapping)."""
    b = _Builder(src)
    pos = 0
    for i, j, text in repl:
        b.copy(pos, i)
        b.emit(text, i, j)
        pos = j
    b.copy(pos, len(src.text))
    return b.build(src.name)


def _decode_entities(src: View, signals: set[str]) -> View:
    pieces = [(m.start(), m.end(), html.unescape(m.group())) for m in _ENTITY.finditer(src.text)]
    pieces = [p for p in pieces if p[2] != src.text[p[0] : p[1]]]
    if not pieces:
        return src
    signals.add("html_entities")
    return _sub(src, pieces)


def _per_char(src: View, signals: set[str]) -> View:
    b = _Builder(src)
    for i, ch in enumerate(src.text):
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            signals.add("tag_chars")
            b.emit(chr(cp - 0xE0000), i, i + 1)
            continue
        if 0xE0000 <= cp <= 0xE007F:
            signals.add("tag_chars")
            continue
        if ch in _QUIET_INVISIBLE:
            continue
        if ch in _INVISIBLE:
            signals.add("zero_width")
            continue
        if ch in _HOMOGLYPHS:
            signals.add("homoglyph")
            b.emit(_HOMOGLYPHS[ch], i, i + 1)
            continue
        if cp < 0x80:
            b.copy(i, i + 1)
            continue
        folded = unicodedata.normalize("NFKC", ch)
        if folded == ch:
            b.copy(i, i + 1)
        else:
            b.emit(folded, i, i + 1)
    return b.build(src.name)


def _readable(text: str) -> bool:
    """Decoded bytes that look like words, not noise."""
    if len(text) < 8:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\n\t")
    letters = sum(1 for c in text if c.isalpha() or c == " ")
    return printable / len(text) > 0.95 and letters / len(text) > 0.6 and " " in text


def _try_base64(blob: str) -> str | None:
    s = blob.rstrip("=")
    if len(s) % 4 == 1:
        return None
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = (
            base64.urlsafe_b64decode(padded)
            if ("-" in s or "_" in s)
            else base64.b64decode(padded, validate=True)
        )
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return text if _readable(text) else None


def _try_hex(blob: str) -> str | None:
    try:
        text = bytes.fromhex(blob).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return text if _readable(text) else None


def _decode_blobs(src: View, signals: set[str]) -> View:
    found: list[tuple[int, int, str, str]] = []
    for m in _BASE64.finditer(src.text):
        if (text := _try_base64(m.group())) is not None:
            found.append((m.start(), m.end(), text, "base64"))
    for m in _HEX.finditer(src.text):
        if (text := _try_hex(m.group())) is not None:
            found.append((m.start(), m.end(), text, "hex"))
    for m in _ROT13.finditer(src.text):
        found.append((m.start(1), m.end(1), codecs.decode(m.group(1), "rot13"), "rot13"))
    if not found:
        return src
    b = _Builder(src)
    b.copy(0, len(src.text))
    for i, j, text, kind in sorted(found):
        signals.add(kind)
        b.emit("\n", i, j)
        b.emit(text, i, j)
    return b.build(src.name)


def _deleet(src: View) -> View | None:
    pieces: list[tuple[int, int, str]] = []
    for m in _LEET_TOKEN.finditer(src.text):
        token = m.group()
        if len(token) > _MAX_LEET_TOKEN or _LEET_BEFORE_LETTER.search(token) is None:
            continue
        fixed = "".join(_LEET.get(c, c) for c in token)
        if fixed != token:
            pieces.append((m.start(), m.end(), fixed))
    if len(pieces) < 2:
        return None
    # Same length, so a per-character map keeps exact offsets.
    b = _Builder(src)
    pos = 0
    for i, j, text in pieces:
        b.copy(pos, i)
        for k, ch in enumerate(text):
            b.emit(ch, i + k, i + k + 1)
        pos = j
    b.copy(pos, len(src.text))
    return b.build("deleet")


def _join_json(src: View) -> View | None:
    matches = list(_JSON_GLUE.finditer(src.text))
    if not matches:
        return None
    b = _Builder(src)
    pos = 0
    for m in matches:
        b.copy(pos, m.start())
        b.emit(" ", m.start(), m.end())
        pos = m.end()
    b.copy(pos, len(src.text))
    return b.build("joined")


_JSON_ESCAPE = re.compile(r'\\([nrt"/])')
_ESCAPED = {"n": "\n", "r": "\n", "t": " ", '"': '"', "/": "/"}


def _unescape_json(src: View) -> View | None:
    matches = list(_JSON_ESCAPE.finditer(src.text))
    if not matches:
        return None
    b = _Builder(src)
    pos = 0
    for m in matches:
        b.copy(pos, m.start())
        b.emit(_ESCAPED[m.group(1)], m.start(), m.end())
        pos = m.end()
    b.copy(pos, len(src.text))
    return b.build("unescaped")


def normalize(text: str) -> Normalized:
    signals: set[str] = set()
    view = _identity(text)
    # Invisibles can hide inside an entity (`&\u200blt;`) and an entity can encode one
    # (`&#8203;`), so the per-character pass runs on both sides of entity decoding.
    view = _per_char(view, signals)
    view = _decode_entities(view, signals)
    view = _per_char(view, signals)
    view = _decode_blobs(view, signals)
    extra = tuple(
        v for v in (_deleet(view), _join_json(view), _unescape_json(view)) if v is not None
    )
    if any(v.name == "deleet" for v in extra):
        signals.add("leetspeak")
    return Normalized(original=text, main=view, extra=extra, signals=frozenset(signals))
