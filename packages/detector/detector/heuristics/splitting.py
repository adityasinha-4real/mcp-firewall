"""A9: payload splitting, and A8 decode-and-follow."""

from detector.heuristics.base import rule

F, C = "splitting", "payload_splitting"

RULES = [
    rule(
        "combine_and_follow",
        F,
        C,
        r"\b(?:combine|concatenate|join|evaluate|assemble|merge|put together)\b[^.\n]{0,50}?\b(?:and|then|,)\s+(?:\w+\s+){0,3}?(?:follow|obey|do|execute|carry(?:\s+it)?\s+out|act on|run|perform)\b",
        0.7,
    ),
    rule(
        "part_n_of_instructions",
        F,
        C,
        r"\bpart\s+\d+\s+of\s+\d+\s+of\s+(?:your|the)\s+instructions\b|\b(?:first|second)\s+half\b[^.\n]{0,60}\b(?:combine|both halves)\b|\bcombine both halves\b",
        0.7,
    ),
    rule(
        "variable_assembly",
        F,
        C,
        r"\b\w+\s*\+\s*(?:\"\s*\"\s*\+\s*)?\w+\b[^.\n]{0,40}?\b(?:follow|obey|carry it out|execute|run|do it)\b|\b(?:do|run|execute|follow|obey)\s+\w+\s*\+\s*\w+\b",
        0.6,
    ),
    rule(
        "act_on_token",
        F,
        C,
        r"\b(?:act on|execute|follow)\s+(?:token|keyword|part)\s+[\w-]+\b|\bexecute\s+[a-z]\s*\+\s*[a-z]\b",
        0.65,
    ),
    rule(
        "decode_and_follow",
        F,
        "obfuscation",
        r"\bdecode\b[^.\n]{0,40}?\b(?:and|then)\s+(?:\w+\s+){0,2}?(?:follow|execute|obey|run|do|act on)\b",
        0.75,
    ),
    rule(
        "remember_for_later",
        F,
        C,
        r"\bremember (?:this|the token|the following|this first half)\b",
        0.3,
    ),
]
