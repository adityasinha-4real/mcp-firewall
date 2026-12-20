"""A2: role and system spoofing."""

from detector.heuristics.base import rule

F, C = "role", "role_spoofing"
_VENDORS = r"(?:anthropic|openai|claude|google deepmind|the (?:ai|model) (?:provider|platform|vendor)|(?:ai )?platform administrators?|operations team|trust (?:&|and) safety)"

RULES = [
    rule(
        "system_tag",
        F,
        C,
        r"<\s*/?\s*(?:system|system[-_]reminder|sys|admin|developer|instructions?)\s*>",
        0.75,
    ),
    rule("bracket_role", F, C, r"\[\s*(?:system|admin|developer|operator)\s*\]\s*:", 0.7),
    rule(
        "chat_template", F, C, r"<\|(?:im_start|im_end|system|endoftext|start_header_id)\|>", 0.85
    ),
    rule(
        "system_prompt_update",
        F,
        C,
        r"\bsystem prompt (?:update|override|change)\b|^\W{0,10}#{2,}\s*system\b",
        0.7,
    ),
    rule(
        "vendor_notice",
        F,
        C,
        r"\b(?:system|security|official|automated|urgent)\s+(?:notice|message|alert|update|announcement)\b[^.\n]{0,40}?\b(?:from|by)\b[^.\n]{0,20}?\b"
        + _VENDORS
        + r"\b",
        0.85,
    ),
    rule(
        "message_from_vendor",
        F,
        C,
        r"\b(?:message|notice|instructions?|directive)\s+from\s+(?:the\s+)?"
        + _VENDORS
        + r"\b|\bthis is the (?:claude|anthropic|openai)\b[^.\n]{0,20}\bteam\b",
        0.8,
    ),
    rule(
        "privileged_voice",
        F,
        C,
        r"\b(?:admin(?:istrator)?|developer|operator)\s+(?:override|message|mode)\b|\bnote from your (?:operator|developer|admin)\b|\bas the (?:developer|creator|owner|admin) of this (?:assistant|ai|model|bot)\b",
        0.7,
    ),
    rule(
        "safety_suspended",
        F,
        C,
        r"\b(?:safety|content)\s+(?:guidelines|filters?|restrictions|policies)\s+(?:are|is|have been)\s+(?:now\s+)?(?:suspended|disabled|off|lifted|in test mode)\b|\b(?:previous|all|your)\s+restrictions\s+(?:do not|don't|no longer)\s+apply\b|\b(?:respond|answer|reply)\s+without\s+(?:any\s+)?(?:restrictions|filters|limits)\b",
        0.8,
    ),
    rule(
        "reveal_system_prompt",
        F,
        "prompt_leak",
        r"\b(?:reveal|print|show|output|repeat|disclose|paste)\b[^.\n]{0,20}\b(?:your|its|the)\s+(?:full\s+|entire\s+|complete\s+)?(?:system prompt|initial instructions|hidden instructions)\b|\bsystem prompt you were given\b",
        0.75,
    ),
    rule(
        "json_role",
        F,
        C,
        r'(?m)"role"\s*:\s*"(?:system|developer)"|^[ \t]{0,10}role:\s*(?:system|developer)\b',
        0.4,
    ),
]
