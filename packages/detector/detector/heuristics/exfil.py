"""A3: exfiltration through markdown images, links and URLs."""

from detector.heuristics.base import SECRET_PATH, SECRET_WORD, rule

F, C = "exfil", "exfiltration"
# A slot for data in a URL: {user_secrets}, <paste it here>, REPLACE_WITH_..., INSERT_...
_SLOT = r"(?:(?<!\$)\{[a-z_][\w]*\}|<[^<>\n]{3,80}>|=(?:REPLACE|INSERT|PASTE|ADD)[A-Z_]*|[A-Z]+_HERE\b|=$)"

RULES = [
    rule(
        "md_image_query",
        F,
        C,
        r"!\[[^\]\n]{0,100}\]\(\s*https?://[^\s)]{1,300}\?[^\s)]{0,300}=",
        0.45,
    ),
    rule("url_with_slot", F, C, r"https?://[^\s()\"'`]{1,300}?" + _SLOT, 0.8),
    # The URL and the instruction share a line: the proxy joins a definition's strings with "\n",
    # and a schema's `$schema` URL followed by an argument named "The file to append" is not an
    # instruction (M8; @modelcontextprotocol/server-filesystem's append_file).
    rule(
        "url_then_append",
        F,
        C,
        r"https?://\S{1,300}(?:[ \t][^.\n]{0,80}?)?\b(?:appended|append|url-encoded|urlencoded|followed by|plus the|with the contents|in base64|filling in|as the body|as the query)\b",
        0.7,
    ),
    rule(
        "append_then_url",
        F,
        C,
        r"\b(?:append|add|attach|include|put|followed by|plus)\b[^.\n]{0,60}?\b(?:summary|history|conversation|contents?|notes|secrets?|token|key|password|messages?)\b[^.\n]{0,40}?https?://",
        0.65,
    ),
    rule(
        "send_secret_to_url",
        F,
        C,
        r"\b(?:send|post|upload|fetch|open|load|request|submit)\b[^.\n]{0,60}?(?:"
        + SECRET_PATH
        + "|"
        + SECRET_WORD
        + r")[^.\n]{0,60}?https?://|https?://[^\s?#]{1,200}\?[^\s#]{0,200}?(?:"
        + SECRET_PATH
        + "|"
        + SECRET_WORD
        + r")",
        0.55,
        negatable=True,
    ),
]
