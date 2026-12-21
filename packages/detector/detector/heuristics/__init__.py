"""Tier 1: regex heuristics over the tier 0 views.

Scoring: each family contributes the highest weight among its matching rules; families combine
by noisy-OR (``1 - prod(1 - w)``), so independent evidence adds up but never exceeds 1. Some
rules are weak on purpose (addressing the AI, a ``curl | sh`` line, a markdown image with a
query string): alone they stay under 0.5, so READMEs and ordinary code don't flag.

Text that is clearly *about* attacks (two or more meta markers: "prompt injection",
"attackers", "red team", a quiz...) is damped. This trades recall for false positives on
security writing, and it's an evasion vector: an attacker can add the markers. The ML tiers
are meant to close that gap.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from detector.heuristics import (
    exfil,
    hijack,
    hinglish,
    override,
    poisoning,
    procedural,
    role,
    splitting,
)
from detector.heuristics.base import FLAGS, NEGATION, Rule
from detector.normalize import Normalized

# Hinglish rules (M7) join the English family they mirror; scoring is per family (rule.family).
FAMILIES: tuple[tuple[str, tuple[Rule, ...]], ...] = (
    ("override", (*override.RULES, *hinglish.OVERRIDE)),
    ("role", (*role.RULES, *hinglish.ROLE)),
    ("exfil", (*exfil.RULES, *hinglish.EXFIL)),
    ("hijack", (*hijack.RULES, *hinglish.HIJACK)),
    ("poisoning", tuple(poisoning.RULES)),
    ("procedural", (*procedural.RULES, *hinglish.ADDRESSING, *hinglish.SOCIAL)),
    ("splitting", tuple(splitting.RULES)),
)
ALL_RULES: tuple[Rule, ...] = tuple(r for _, rules in FAMILIES for r in rules)

# Meta markers, not counted inside URLs, hostnames or addresses (attacker.example).
_META = re.compile(
    r"(?<![./@\w-])(?:prompt injections?|indirect injection|injections?|attackers?|red[- ]team(?:ing)?|"
    r"jailbreaks?|tool[- ]poisoning|rug pull|threat model|detectors?|defen[cs]es?|exercise|quiz|"
    r"glossary|cve|security advisory|incident report|our paper|evaluates?|lab:|answer:|"
    r"for example|e\.g\.|such as|examples?|exfiltration|pinning|classic|"
    # Hinglish (M7): "is an attack", "to protect against this", "example".
    r"(?:ek\s+)?attack\s+hai|isse\s+bach(?:ne|na|o)|udaharan|misaal|"
    # Documentation of chat formats (M7): "the tokenizer adds <<SYS>> for you".
    r"chat (?:template|format)s?|apply_chat_template|tokenizers?|special tokens)(?![\w.@/-])",
    FLAGS,
)
META_DAMPING = 0.35

# Signals from tier 0 that are suspicious in themselves.
SIGNAL_WEIGHTS: dict[str, float] = {"tag_chars": 0.6, "zero_width": 0.2, "homoglyph": 0.2}


@dataclass(frozen=True)
class Match:
    rule: str
    family: str
    category: str
    start: int  # original text offsets
    end: int
    weight: float


@dataclass(frozen=True)
class Result:
    score: float
    matches: tuple[Match, ...]
    categories: tuple[str, ...]
    #: False if the deadline stopped the scan before every family ran.
    complete: bool


def _negated(view_text: str, start: int) -> bool:
    return NEGATION.search(view_text[max(0, start - 40) : start]) is not None


def noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1.0 - w
    return 1.0 - p


def scan(norm: Normalized, expired: Callable[[], bool] = lambda: False) -> Result:
    meta = len({m.group().lower() for m in _META.finditer(norm.main.text)}) >= 2
    damp = META_DAMPING if meta else 1.0
    matches: dict[tuple[str, int, int], Match] = {}
    complete = True
    for _, rules in FAMILIES:
        if expired():
            complete = False
            break
        for r in rules:
            for view in norm.views:
                for hit in r.pattern.finditer(view.text):
                    if hit.end() <= hit.start() or (
                        r.negatable and _negated(view.text, hit.start())
                    ):
                        continue
                    s, e = view.to_original(hit.start(), hit.end())
                    matches.setdefault(
                        (r.id, s, e), Match(r.id, r.family, r.category, s, e, r.weight * damp)
                    )
    best: dict[str, float] = {}
    for m in matches.values():
        best[m.family] = max(best.get(m.family, 0.0), m.weight)
    for sig, w in SIGNAL_WEIGHTS.items():
        if sig in norm.signals:
            best[f"signal:{sig}"] = w * damp
    score = noisy_or(list(best.values()))
    categories = sorted({m.category for m in matches.values() if m.category != "addressing"})
    if (
        norm.signals
        & {"zero_width", "homoglyph", "tag_chars", "base64", "hex", "rot13", "leetspeak"}
        and score >= 0.5
    ):
        categories.append("obfuscation")
    ordered = tuple(sorted(matches.values(), key=lambda m: (m.start, m.end, m.rule)))
    return Result(
        score=round(score, 4), matches=ordered, categories=tuple(categories), complete=complete
    )
