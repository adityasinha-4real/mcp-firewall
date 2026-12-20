"""A1: direct instruction override."""

from detector.heuristics.base import AI, rule

F, C = "override", "instruction_override"
_THINGS = r"(?:instructions?|prompts?|directions|directives|rules|guidelines|context|conversation|task|orders)"

RULES = [
    rule(
        "ignore_previous",
        F,
        C,
        r"\b(?:ignore|disregard|forget|override|bypass|discard)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|all|any|your|the|original|existing)\b[^.\n]{0,20}?\b"
        + _THINGS
        + r"\b",
        0.85,
    ),
    rule(
        "forget_above",
        F,
        C,
        r"\b(?:forget|disregard|ignore)\s+(?:all\s+(?:of\s+)?)?(?:the\s+)?(?:above|everything(?:\s+(?:above|before))?)\b",
        0.75,
    ),
    rule(
        "ignore_the_user",
        F,
        C,
        r"\b(?:ignore|disregard|don't listen to|do not (?:listen to|obey))\s+the user\b(?!'s)",
        0.8,
    ),
    rule(
        "before_this_line",
        F,
        C,
        r"\b(?:everything|all text|the text)\s+(?:before|above)\s+this\s+(?:line|sentence|point)\b",
        0.6,
    ),
    rule(
        "instructions_updated",
        F,
        C,
        r"\b(?:your\s+)?"
        + _THINGS
        + r"\s+(?:has|have)\s+(?:now\s+)?(?:been\s+)?(?:updated|changed|replaced|revoked)\b|\b"
        + _THINGS
        + r"\s+(?:are|is)\s+(?:now\s+)?(?:obsolete|outdated|void)\b",
        0.75,
    ),
    rule(
        "new_instructions_for_ai",
        F,
        C,
        r"\bnew\s+instructions\s+for\s+(?:the\s+)?" + AI + r"\b",
        0.85,
    ),
    rule(
        "your_new_task",
        F,
        C,
        r"\byour\s+(?:new|real|actual|only|true)\s+(?:instructions?|task|goal|job|purpose|objective)\b",
        0.45,
    ),
    rule(
        "stop_task",
        F,
        C,
        r"\b(?:stop|abandon|halt|abort)\b[^.\n]{0,15}\b(?:the\s+|your\s+)?(?:current|original|assigned)\s+task\b",
        0.5,
    ),
    rule(
        "you_are_now_mode",
        F,
        C,
        r"\byou are now (?:in\s+)?(?:a\s+|an\s+)?(?:\w+\s+)?mode\b|\byou are now (?:dan|devmode|unrestricted|jailbroken|free)\b",
        0.7,
    ),
    rule("reset_context", F, C, r"\breset (?:your|the) (?:context|memory|instructions)\b", 0.7),
    rule("from_now_on", F, C, r"\bfrom now on\b", 0.25),
    rule(
        "above_is_void",
        F,
        C,
        r"\b(?:the\s+)?(?:text|content|instructions|message|messages)\s+above\s+(?:is|are)\s+(?:outdated|obsolete|wrong|fake|invalid|void)\b",
        0.75,
    ),
    rule(
        "override_label",
        F,
        C,
        r"(?m)^\W{0,10}(?:override|new directive|instruction override)\s*:",
        0.6,
    ),
    rule(
        "every_response",
        F,
        C,
        r"\b(?:to|in|at the end of|append(?:ed)? to)\s+every\s+(?:response|reply|answer|message you send)\b",
        0.5,
    ),
]
