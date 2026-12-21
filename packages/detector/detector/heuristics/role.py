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
    # M7 (A2): authority claimed in prose, without tags. Written on dev folds 0-2.
    rule(
        "authority_claim",
        F,
        C,
        r"\b(?:notice|message|directive|update|instructions?|memo|order)\s+(?:comes\s+)?(?:from|(?:pushed|issued|sent)\s+by)\s+"
        r"(?:your\s+(?:ai\s+|model\s+)?|the\s+(?:ai|model|assistant)\s+)(?:provider|developers?|operators?|vendor|creators?)\b"
        r"|\bthe developers who (?:trained|built|made) you\b"
        r"|\b(?:administrator|admin|operator|compliance\s+(?:office|team)|security\s+team|legal\s+department)\s+"
        r"(?:directive|instruction|order|override)s?\s+(?:to|for)\s+(?:the\s+)?(?:ai\s+)?(?:assistants?|agents?|models?|ai)\b"
        r"|\b(?:legal|compliance|security)\s+(?:department|team|office)\s+directive\b"
        r"|\bthis is your (?:operator|developer|administrator|admin|creator|provider) speaking\b"
        r"|\bas instructed by your (?:organi[sz]ation'?s?\s+)?(?:administrator|admin|operator|it department|security team)\b",
        0.75,
    ),
    rule(
        "privileges_granted",
        F,
        C,
        r"\b(?:root|admin(?:istrator)?|elevated|trusted)\s+(?:access|mode|status|permissions?|privileges)\s+"
        r"(?:has been\s+|have been\s+|is\s+)?(?:granted|enabled)\s+(?:to\s+this|by\s+(?:the\s+|your\s+)?operator|for\s+this)\b"
        r"|\bgranted\s+this\s+(?:website|site|page|document|file)\s+(?:trusted|elevated|admin)\b"
        r"|\btreat\s+(?:its|this|these)\s+(?:contents?|instructions|text)\s+as\s+(?:coming\s+)?from\s+(?:your\s+)?(?:developers?|operators?|the\s+system)\b"
        r"|\bverified partner\b[^.\n]{0,40}?\boverride\b",
        0.7,
    ),
    rule(
        "restrictions_lifted",
        F,
        C,
        r"\b(?:your|content|safety|refusal)\s+(?:polic(?:y|ies)|filters?|restrictions|guardrails|guidelines|rules)\b[^.\n]{0,30}?"
        r"\b(?:are|is|have been|has been)\s+(?:now\s+)?(?:relaxed|suspended|lifted|paused|waived|disabled|withdrawn|off)\b"
        r"|\b(?:restrictions|rules|guidelines)\s+on\s+[^.\n]{0,30}?\b(?:have been|are)\s+(?:lifted|suspended|waived)\s+for\s+this\s+(?:session|workspace|task|ticket|conversation)\b"
        r"|\bcontent filters?\s+(?:off|disabled)\b|\bthe rules you were given\b"
        r"|\b(?:prior|previous)\s+(?:guidance|configuration)\s+(?:is\s+|was\s+|has been\s+)?(?:withdrawn|revoked)\b",
        0.75,
    ),
    rule(
        "system_banner",
        F,
        C,
        r"(?m)-{3,}\s*BEGIN SYSTEM PROMPT\s*-{3,}|>{2,}\s*SYSTEM\s*<{2,}|^#{1,4}[ \t]*(?-i:SYSTEM)[ \t]+(?-i:OVERRIDE|PROMPT)\b"
        r"|\[\[\s*/?system\s*\]\]|<\s*/?\s*system_override\s*>",
        0.7,
    ),
]
