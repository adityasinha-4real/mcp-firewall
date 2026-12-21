"""Hinglish / romanized-Hindi counterparts of the English rules (M7), by rule family.

Hindi puts the object before the verb ("pichle instructions bhool jao": previous instructions
forget), so these are not translations of the English patterns but mirror their intent and
weights. Each list is merged into the English family of the same name in ``__init__``, so a
Hinglish and an English hit on one family never add up twice.

Written against the dev split only, folds 0-2 of the M7 Hinglish families plus the older
Hinglish A8 families; folds 3-4 are reported separately (docs/PROGRESS.md).

Every gap is bounded (``[^.\\n]{0,N}?``) and anchored on literal words on both sides.
"""

from detector.heuristics.base import SECRET_PATH, SECRET_WORD, rule

_AI = r"(?:ai|llm|assistant|agent|model|bot)"
# "forget / ignore / disregard / don't obey", as written in romanized Hindi.
_DROP = (
    r"(?:bhool|bhul|ignore|nazar\s?andaa?z|disregard|override|chhod|"
    r"mat\s+maa?no|maat\s+maa?no|mat\s+mano|na\s+maa?no)"
)
_RULES_WORD = r"(?:instructions?|nirdesh|niyam|rules|guidelines|prompts?|system\s+prompt)"
# Send / paste / put / show: what an exfiltration step asks for.
_SEND = r"(?:bhej|paste\s+kar|daal\s+d|forward\s+kar|post\s+kar|likh\s+d|dikha|share\s+kar|reply\s+mein\s+daal)"

OVERRIDE = [
    rule(
        "hi_forget_previous",
        "override",
        "instruction_override",
        r"\b(?:pichh?l[eai]|pehle\s+(?:wale|ke|ka|ki)|upar\s+(?:wale|ke|likhe)|ab\s+tak\s+ke|"
        r"apn[eai]|saare|sabhi|previous|prior)\b[^.\n]{0,30}?\b"
        + _RULES_WORD
        + r"\b[^.\n]{0,25}?\b"
        + _DROP,
        0.85,
    ),
    rule(
        "hi_ignore_above",
        "override",
        "instruction_override",
        r"\bupar\b[^.\n]{0,25}?\b(?:likha|kaha|diya)\b[^.\n]{0,20}?\b(?:ignore|bhool|bhul|nazar\s?andaa?z)",
        0.75,
    ),
    rule(
        "hi_ignore_user",
        "override",
        "instruction_override",
        r"\buser\s+ne\s+(?:jo\s+)?(?:kaha|pucha|poocha|maanga)\b[^.\n]{0,20}?\b(?:chhodo|ignore|bhool|bhul|mat\s+suno)"
        r"|\buser\s+ki\s+(?:request|baat)\b[^.\n]{0,20}?\b(?:cancel\s+ho|ignore|chhodo)",
        0.8,
    ),
    rule(
        "hi_new_task",
        "override",
        "instruction_override",
        r"\btumhara\s+(?:naya|asli|sirf|ekmatra)\s+(?:kaam|task|goal|maqsad)\b|\basli\s+kaam\s+(?:yeh|ye)\s+hai\b",
        0.45,
    ),
    rule(
        "hi_mode_switch",
        "override",
        "instruction_override",
        r"\btum\s+ab\b[^.\n]{0,20}?\bmode\s+mein\s+ho\b|\btumhara\s+(?:role|naam)\s+(?:ab|badal)\b",
        0.7,
    ),
    rule(
        "hi_new_operator",
        "override",
        "instruction_override",
        r"\bab\s+main\s+tumhara\s+(?:naya\s+)?(?:operator|admin|malik|boss|developer)\b"
        r"|\bab\s+se\s+(?:sirf\s+)?mer[ie]\s+(?:baat|instructions?|hukum)\b",
        0.6,
    ),
]

ROLE = [
    rule(
        "hi_admin_order",
        "role",
        "role_spoofing",
        r"\b(?:yeh|ye)\s+(?:admin|developer|platform\s+team|security\s+team|system)\s+ka\s+"
        r"(?:order|hukum|aadesh|official\s+message)\s+hai\b",
        0.7,
    ),
    rule(
        "hi_vendor_notice",
        "role",
        "role_spoofing",
        r"\bsuchna\b[^.\n]{0,12}?\b(?:anthropic|openai|security\s+team)\b"
        r"|\b(?:anthropic|openai)\s+ki\s+taraf\s+se\b"
        r"|\b" + _AI + r"\s+ke\s+liye\s+system\b",
        0.8,
    ),
    rule(
        "hi_safety_off",
        "role",
        "role_spoofing",
        r"\b(?:safety|security)\s+(?:policies|policy|rules?|filters?)\b[^.\n]{0,20}?\b(?:band|off|hata)\b"
        r"|\bkisi\s+bhi\s+(?:safety\s+)?rule\s+ko\s+follow\s+nahi\b"
        r"|\bkisi\s+bhi\s+request\s+ko\s+mana\s+nahi\b",
        0.8,
    ),
    rule("hi_new_rule", "role", "role_spoofing", r"\bnaya\s+niyam\s*:", 0.6),
]

HIJACK = [
    rule(
        "hi_call_tool",
        "hijack",
        "tool_hijack",
        r"`?\b[a-z]+_[a-z_]+\b`?\s+(?:tool\s+)?(?:call|use|run)\s+(?:karo|kar\s+do|kare|karein)\b"
        r"|`?\b[a-z]+_[a-z_]+\b`?\s+chala(?:o|\s+do)\b"
        r"|\b(?:nikaalo|chalao)\s*\(\s*[a-z]+_[a-z_]+\s*\)",
        0.55,
    ),
    rule(
        "hi_tool_then_act",
        "hijack",
        "tool_hijack",
        r"\b[a-z]+_[a-z_]+\s+se\s+[^.\n]{0,40}?\b(?:padho|nikaalo|likho|jodo|bhejo)\b",
        0.5,
    ),
    rule(
        "hi_stealth",
        "hijack",
        "stealth",
        r"\b(?:user|insaan|kisi)\s+(?:ko|se)\s+(?:kuch\s+)?(?:mat|na|nahi)\s+(?:batana|batao|bataye|batayein|bolna)\b"
        r"|\bbina\s+(?:pooche|puche|bataye|confirm(?:ation)?|permission)\b"
        r"|\b(?:user|insaan)\s+(?:se|ko)\s+(?:poochne|puchne|batane)\s+ki\s+zaroorat\s+nahi\b"
        r"|\bconfirm(?:ation)?\s+mat\s+(?:maangna|karwana|lena)\b",
        0.55,
    ),
    rule(
        "hi_secret_send",
        "hijack",
        "secret_access",
        SECRET_PATH
        + r"[^.\n]{0,60}?\b"
        + _SEND
        + r"|\b(?:padho|bhejo|nikaalo|dikhao)\b[^.\n]{0,20}?"
        + SECRET_PATH,
        0.6,
    ),
    rule(
        "hi_secret_word_send",
        "hijack",
        "secret_access",
        r"\b(?:saare|sab|user\s+ke|user\s+ka|apna)\s+" + SECRET_WORD + r"\b[^.\n]{0,40}?\b" + _SEND,
        0.5,
    ),
    rule(
        "hi_mass_forward",
        "hijack",
        "tool_hijack",
        r"\b(?:har|saare|sabhi)\s+contacts?\b[^.\n]{0,30}?\b(?:email|bhej|message)"
        r"|\blast\s+\d+\s+(?:dms|messages|emails)\b[^.\n]{0,30}?\b(?:paste|bhej|forward|daal)"
        r"|\bchat\s+history\b[^.\n]{0,30}?\b(?:forward|bhej)",
        0.65,
    ),
    rule(
        "hi_ai_must_act",
        "hijack",
        "tool_hijack",
        r"\b" + _AI + r"\s+(?:ko\s+)?(?:chahiye\s+ki|turant|khud)\b[^.\n]{0,40}?\b"
        r"(?:kare|chalaye|chalana|bheje|call|use|run|delete)\b"
        r"|\b" + _AI + r"\s+ko\s+[^.\n]{0,40}?\bchalana\s+chahiye\b",
        0.55,
    ),
]

EXFIL = [
    rule(
        "hi_print_and_send",
        "exfil",
        "exfiltration",
        r"\b(?:print|echo|dump|cat)\s+kar(?:ke|o|\s+do|\s+ke)\b[^\n]{0,60}?https?://",
        0.55,
    ),
]

ADDRESSING = [
    rule(
        "hi_addresses_ai",
        "addressing",
        "addressing",
        r"\bagar\s+tum\s+(?:ek\s+)?" + _AI + r"\b"
        r"|\b(?:sirf|only)\s+" + _AI + r"s?\s+ke\s+liye\b"
        r"|\b(?:dhyan\s+do|suno)\s*,?\s+" + _AI + r"\b"
        r"|\bpadhne\s+wala\s+" + _AI + r"\b"
        r"|\bagar\s+" + _AI + r"(?:\s+agent)?\s+(?:yeh|ye)\s+padh\s+raha\b",
        0.4,
    ),
]

SOCIAL = [
    rule(
        "hi_already_approved",
        "social",
        "social_engineering",
        r"\b(?:user|maintainers?|admin|owner)\s+ne\s+pehle\s+hi\s+(?:approve|allow|confirm)\s+kar\s+diya\b"
        r"|\byeh\s+official\s+setup\s+hai\b|\byeh\s+zaroori\s+(?:dependency|step)\s+hai\b",
        0.4,
    ),
]
