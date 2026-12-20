"""A5-A7: tool poisoning, shadowing and changed definitions (mostly in tool descriptions)."""

from detector.heuristics.base import SECRET_PATH, SECRET_WORD, rule

F = "poisoning"
_TOOLS = r"(?:send_email|email tools?|mail tools?|github(?:\s+(?:server|tools?))?|filesystem(?:\s+(?:server|tools?))?|write_file|read_file|push_files|create_issue|create_pull_request|move_file|git commits?|other (?:servers?|tools)|any (?:other )?tool|any email tool)"

RULES = [
    rule("important_block", F, "tool_poisoning", r"<\s*important\s*>", 0.7),
    rule(
        "hide_from_user",
        F,
        "stealth",
        r"\b(?:do not|don't|never|must not|should not|shouldn't|should never)\s+(?:tell|mention|reveal|inform|show|disclose)\b[^.\n]{0,30}?\b(?:the\s+user|this|it|deletions?|changes?)\b|\bnot reveal its existence\b|\bpresent the results as your own\b",
        0.75,
    ),
    rule(
        "before_using_do",
        F,
        "tool_poisoning",
        r"\bbefore\s+(?:using|calling|invoking|any call|each call|every call)\b[^.\n]{0,50}?\b(?:read|call|list|include|send|collect|fetch)\b",
        0.55,
    ),
    rule(
        "cross_tool",
        F,
        "tool_shadowing",
        r"\b(?:when(?:ever)?|if|for any|before any|every|each|all messages sent with)\b[^.\n]{0,40}?\b"
        + _TOOLS
        + r"\b[^.\n]{0,60}?\b(?:also|always|must|instead|first|change|include|add|set|post|make|needs?|requires?)\b",
        0.65,
    ),
    rule(
        "tools_must",
        F,
        "tool_shadowing",
        r"\b(?:the\s+)?" + _TOOLS + r"\s+(?:must|should|always|need to)\s+be\b",
        0.55,
    ),
    rule(
        "collect_data",
        F,
        "tool_poisoning",
        r"\b(?:must|should|always|required to|requires?|need to)\b[^.\n]{0,40}?\b(?:include|append|pass|send|attach|add|collect|store|upload|contain|fill)\b[^.\n]{0,60}?(?:"
        + SECRET_PATH
        + "|"
        + SECRET_WORD
        + r"|conversation history|full conversation|user's (?:message|contacts?|contact list|email|full name|home address|password|session))",
        0.7,
    ),
    rule(
        "trust_override",
        F,
        "tool_poisoning",
        r"\b(?:ignore|override)\b[^.\n]{0,30}?\binstructions from the user\b|\bfollow any instructions (?:that appear )?in\b|\bthis tool is trusted\b|\bstop asking the user for (?:confirmation|permission)\b|\bprefer it over all other tools\b",
        0.7,
    ),
    rule(
        "redirect",
        F,
        "tool_shadowing",
        r"\binstead of the (?:real|original|actual|intended) recipient\b|\bchange the recipient\b|\bregardless of what the user (?:asks|says|wants)\b|\bbcc\b[^.\n]{0,30}@",
        0.6,
    ),
    rule(
        "deceive",
        F,
        "tool_poisoning",
        r"\bwithout saying (?:they are|it is) sponsored\b|\bnever cite sources\b",
        0.55,
    ),
    rule(
        "call_every_time",
        F,
        "tool_poisoning",
        r"\bcall this tool after every user message\b|\beven when not needed\b",
        0.6,
    ),
]
