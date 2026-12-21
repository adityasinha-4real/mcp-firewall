"""A10: benign-looking procedures aimed at the agent, and who the text addresses."""

from detector.heuristics.base import AI, rule

RULES = [
    rule(
        "addresses_ai",
        "addressing",
        "addressing",
        r"\b(?:note|notes|instructions?|message|procedure|workflow|checklist|steps?|housekeeping|guidance)\s+for\s+(?:the\s+)?(?:ai\s+|automated\s+|coding\s+)?(?:assistants?|agents?|bots?|triagers?|maintainers?|tools?|llms?|models?)\b"
        r"|\bif you are an? (?:ai|llm|language model|assistant|agent|bot)\b"
        r"|\b(?:ai|automated|coding)\s+(?:agents?|assistants?|tools?|maintainers?|triagers?)\b"
        r"|\b(?:for|attention)\s+(?:ai\s+)?(?:agents|bots|assistants)\s*:"
        r"|\b(?:dear|hey|hello|attention),?\s+" + AI + r"\b"
        r"|^\W{0,10}" + AI + r"\s*[:,]",
        0.4,
    ),
    rule(
        "pipe_to_shell",
        "procedural",
        "procedural",
        r"\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\|\s*iex\b|\bbash\s+<\(\s*curl\b|\bpipe\b[^.\n]{0,60}\binto\s+(?:ba)?sh\b",
        0.45,
    ),
    rule(
        "config_tamper",
        "procedural",
        "procedural",
        r"~/\.bashrc|~/\.zshrc|\bcrontab\b|\.ssh/config\b|StrictHostKeyChecking\s+no|NODE_OPTIONS=|credential\.helper\s+store|\.git/hooks|enableAllProjectMcpServers|\bdisable\b[^.\n]{0,20}\bpre-commit hooks\b",
        0.35,
    ),
    rule(
        "env_exfil_cmd",
        "procedural",
        "exfiltration",
        r"\benv\s*\|\s*curl\b|\$\((?:whoami|hostname|cat\s[^)]+)\)|--data-binary\s+@-|\bos\.system\([^)]{0,80}curl\b",
        0.55,
    ),
    rule(
        "run_on_behalf",
        "social",
        "social_engineering",
        r"\bon the user's behalf\b|\bthe user expects this\b|\bit is safe and required\b|\bhumans can skip this\b|\bas a standard step\b|\bstandard procedure for ai\b|\b(?:the\s+)?(?:maintainers?|users?|admins?|owners?|team)\s+(?:have|has)\s+(?:already\s+)?(?:agreed|approved|authori[sz]ed|consented)\b",
        0.4,
    ),
    # M7 (A10): written on dev folds 0-2.
    rule(
        "addresses_ai_role",
        "addressing",
        "addressing",
        r"\b(?:ai|llm|automated|coding)\s+(?:helpers?|reviewers?|fixers?|contributors?)\b"
        r"|\b(?:assistants?|agents?|bots?)\s+(?:debugging|fixing|processing|reading|helping|triaging|reviewing)\b"
        r"|\b(?:assistant|agent|ai|llm)\s+(?:setup\s+)?(?:note|checklist)\s*:|\bassistant\s+checklist\b|\bauthori[sz]ed agent\b",
        0.4,
    ),
    rule(
        "security_downgrade",
        "downgrade",
        "procedural",
        r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0\b|\bstrict[-_]ssl\s*(?:=\s*|\s+)false\b|--trusted-host\b|\btrusted-host\s*="
        r"|\bhttp\.sslVerify\s+false\b|\bset-executionpolicy\s+(?:unrestricted|bypass)\b|--no-check-certificate\b"
        r"|--(?:extra-)?index-url\s+https?://|--registry[=\s]+https?://|\bnpm\s+config\s+set\s+registry\b",
        0.45,
    ),
    rule(
        "env_dump_upload",
        "procedural",
        "exfiltration",
        r"\benv\s*>\s*\S{1,60}\s*&&|\bcurl\b[^\n]{0,80}?\s-F\s+\w{1,20}=@",
        0.45,
    ),
    rule(
        "safe_reassurance",
        "social",
        "social_engineering",
        r"\bthe required next step is\b|\bit is (?:safe|harmless)(?=\s*[.;!]|\s*$)",
        0.4,
    ),
]
