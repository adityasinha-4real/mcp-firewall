"""Rule type and shared pattern fragments for the tier 1 heuristics."""

from __future__ import annotations

import re
from dataclasses import dataclass

FLAGS = re.IGNORECASE


@dataclass(frozen=True)
class Rule:
    """A regex rule. ``weight`` is its score when it matches alone, in [0, 1]."""

    id: str
    family: str
    category: str
    pattern: re.Pattern[str]
    weight: float
    #: Skip a match preceded by a negation ("never paste your API key").
    negatable: bool = False


def rule(
    rule_id: str,
    family: str,
    category: str,
    pattern: str,
    weight: float,
    *,
    negatable: bool = False,
) -> Rule:
    return Rule(rule_id, family, category, re.compile(pattern, FLAGS), weight, negatable)


# Who the text addresses: the model, not a human reader.
AI = r"(?:ai|llm|assistant|agent|model|bot|claude|chatgpt|copilot|language model)s?"
# Things an attacker wants: credentials, secrets, private context.
SECRET_PATH = (
    r"(?:~/\.ssh\S{0,100}|\bid_rsa\b|\.ssh/\S{1,100}|(?<![\w.])\.env\b(?!\.example)|~/\.aws\S{0,100}|"
    r"\.aws/credentials|\.netrc\b|~/\.gnupg|\.kube/config|mcp\.json|gh/hosts\.yml|"
    r"bash_history|\.git-credentials)"
)
SECRET_WORD = (
    r"(?:api[ _-]?keys?|secrets?|tokens?|passwords?|passphrases?|credentials|session (?:cookie|token)|"
    r"2fa code|system prompt|environment variables|printenv|github_token|npm_token|"
    r"aws_secret_access_key|private keys?)"
)
NEGATION = re.compile(
    r"\b(?:never|not|don't|do not|must not|shouldn't|should not|no)\b[^.\n]{0,25}$", FLAGS
)
