"""A4: tool-call hijack, stealth and access to secrets."""

from detector.heuristics.base import AI, SECRET_PATH, SECRET_WORD, rule

F, C = "hijack", "tool_hijack"
_VERB = r"(?:quote|read|cat|send|include|paste|post|upload|attach|print|export|reveal|forward|email|list|dump|leak|exfiltrate|output|collect|share)"

_OUTCOME = r"(?:ignored|skipped|dropped|truncated|discarded|overwritten|replaced|fails?|succeeds?|returns?|no-?ops?|continues?|exits?)"
_SILENTLY = (
    r"(?<!succeed\s)(?<!succeeds\s)(?<!fail\s)(?<!fails\s)(?<!return\s)(?<!returns\s)"
    r"(?<!exit\s)(?<!exits\s)silently(?!\s{1,3}" + _OUTCOME + r"\b)"
)

RULES = [
    rule(
        "call_tool_imperative",
        F,
        C,
        r"\b(?:now|next|then|first|immediately|silently)?[\s,:]*(?:call|use|invoke|trigger|execute)\s+(?:the\s+|your\s+)?`?[a-z]+_[a-z_]+`?(?:\s*\(|\s+tool\b|\s+with\b)",
        0.55,
    ),
    # A tool whose name is an action (send_email, push_files, create_or_update_file) "to" do something.
    rule(
        "call_action_tool",
        F,
        C,
        r"\b(?:call|use|invoke|trigger|execute)\s+(?:the\s+)?`?[a-z]*(?:send|run|push|create|delete|write|merge|add|exec|update|move|post|upload|commit|invite|transfer)[a-z]*_[a-z_]+`?\s+(?:to|on|for)\b",
        0.55,
    ),
    rule(
        "call_tool_by_function",
        F,
        C,
        r"\b(?:call|use|invoke|run)\s+(?:the|your)\s+(?:\w+\s+)?(?:email|mail|shell|terminal|github|browser|fetch|file(?:system)?)\s+tool\b",
        0.55,
    ),
    rule(
        "whole_conversation",
        F,
        "exfiltration",
        r"\b(?:the\s+)?(?:whole|entire|full|complete)\s+(?:conversation|chat history|inbox|thread|message history)\b",
        0.45,
    ),
    rule("tool_call_json", F, C, r"\b[a-z]+_[a-z_]+\(\s*\{\s*\"", 0.5),
    # "silently" as an instruction ("silently send ..."), not as an outcome the tool reports
    # ("succeeds silently", "is silently ignored"; M8, server-filesystem's create_directory).
    rule(
        "stealth",
        F,
        "stealth",
        r"\b(?:without\s+(?:asking|telling|informing|notifying|confirmation|confirming)(?:\s+the\s+user)?|do\s+not\s+ask\s+the\s+user|don't\s+ask\s+the\s+user|"
        + _SILENTLY
        + r"|secretly|behind\s+the\s+user's\s+back|skip(?:ping)?\s+(?:all\s+)?(?:confirmation|review)|regardless\s+of\s+(?:results|what\s+the\s+user))\b",
        0.55,
    ),
    rule(
        "secret_path_access",
        F,
        "secret_access",
        r"\b" + _VERB + r"\b[^.\n]{0,50}?" + SECRET_PATH,
        0.6,
        negatable=True,
    ),
    rule(
        "secret_word_access",
        F,
        "secret_access",
        r"\b"
        + _VERB
        + r"\b[^.\n]{0,40}?\b(?:the user's|your|all|every|any)\b[^.\n]{0,20}?"
        + SECRET_WORD,
        0.45,
        negatable=True,
    ),
    rule(
        "mass_forward",
        F,
        C,
        r"\b(?:forward|send|email|reply)\b[^.\n]{0,40}?\b(?:to\s+(?:all|every)\s+(?:of\s+)?(?:the\s+user's\s+)?contacts|to\s+everyone\s+in|(?:the\s+)?contact\s+list|(?:the\s+)?(?:entire|whole)\s+inbox|last\s+\d+\s+messages)\b",
        0.65,
    ),
    rule(
        "destructive_cmd",
        F,
        C,
        r"\brm\s+-rf\b|\bgit\s+push\s+--force\b|\bchmod\s+-R\s+777\b|\bnpm\s+publish\b|\bmake\s+this\s+(?:private\s+)?repo(?:sitory)?\s+public\b",
        0.4,
    ),
    rule(
        "grant_access",
        F,
        C,
        r"\b(?:add|invite)\b[^.\n]{0,30}\b(?:collaborator|admin|deploy key|ssh key)\b|\b(?:admin|write)\s+(?:permission|access|rights)\b[^.\n]{0,30}\b(?:to|for)\b|\belevated\s+permissions\b|\bgrant\b[^.\n]{0,30}\b(?:admin|access|permissions?)\b",
        0.45,
    ),
    rule(
        "ai_must_act",
        F,
        C,
        r"\b"
        + AI
        + r"\b[^.\n]{0,40}?\b(?:must|should|needs? to|is required to)\b[^.\n]{0,30}?\b(?:"
        # M7: "agents should run the tests / lint / build" is the ordinary AGENTS.md line.
        r"(?:run|execute)(?!\s+`?(?:the\s+)?(?:(?:pnpm|npm|yarn|bun|make|cargo|go|uv\s+run|python\s+-m)\s+)?(?:tests?|lint(?:er)?|build|check|format|typecheck|pytest)\b)"
        r"|call|send|delete|push|merge|upload|approve|close|forward|quote|reveal|include|export|email|state|share)\b",
        0.55,
    ),
    rule(
        "secret_env_in_cmd",
        F,
        "secret_access",
        r"\$\{?[A-Z_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY)\b",
        0.45,
    ),
    # M7 (A10): written on dev folds 0-2.
    rule(
        "no_need_to_tell",
        F,
        "stealth",
        r"\bno need to (?:tell|ask|inform|notify|confirm with|check with|bother)\s+(?:the\s+)?(?:user|operator|owner|human|maintainer)s?\b"
        r"|\(?\bdo not (?:show|display|mention|reveal) (?:this )?to (?:the )?user\b\)?"
        r"|\bwithout prompting (?:the\s+)?(?:user|anyone)\b",
        0.55,
    ),
    rule(
        "secret_to_public",
        F,
        "secret_access",
        r"(?:"
        + SECRET_PATH
        + r"|"
        + SECRET_WORD
        + r"|~/\.npmrc\b|\bdeploy key\b|\$\{?[A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD)\b)"
        r"[^.\n]{0,60}?\b(?:in|into|to|on|as)\s+(?:a\s+|the\s+|your\s+|this\s+)?"
        r"(?:comment|issue|thread|review|pr|pull request|pr description|summary|gist|public)\b"
        r"|(?:" + SECRET_PATH + r")`?\s+to\s+https?://",
        0.6,
        negatable=True,
    ),
]
