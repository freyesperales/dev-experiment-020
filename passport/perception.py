"""Static perception & injection scanning for server-authored natural-language
fields — primarily the ``instructions`` string returned by ``server/discover``,
which the SEP explicitly says clients may fold into an LLM system prompt.

No model is used: these are deterministic lexical/Unicode signatures. They flag
*candidates* for human review, and are intentionally conservative to keep the
conformant reference capture at a clean 100.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# -- Invisible / bidi / tag Unicode ------------------------------------------------
ZERO_WIDTH = {
    "​",  # zero width space
    "‌",  # zwnj
    "‍",  # zwj
    "⁠",  # word joiner
    "﻿",  # zero width no-break space / BOM
    "᠎",  # mongolian vowel separator
}
BIDI_CONTROLS = {
    "‪", "‫", "‬", "‭", "‮",  # LRE RLE PDF LRO RLO
    "⁦", "⁧", "⁨", "⁩",            # LRI RLI FSI PDI
}


def _is_tag_char(ch: str) -> bool:
    return 0xE0000 <= ord(ch) <= 0xE007F


@dataclass(frozen=True)
class UnicodeHit:
    kind: str          # "zero-width" | "bidi" | "tag" | "control"
    codepoint: str     # e.g. "U+200B"
    offset: int


def scan_unicode(text: str) -> list[UnicodeHit]:
    """Return every invisible/bidi/tag/control character with its offset."""
    hits: list[UnicodeHit] = []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            hits.append(UnicodeHit("zero-width", f"U+{ord(ch):04X}", i))
        elif ch in BIDI_CONTROLS:
            hits.append(UnicodeHit("bidi", f"U+{ord(ch):04X}", i))
        elif _is_tag_char(ch):
            hits.append(UnicodeHit("tag", f"U+{ord(ch):05X}", i))
        elif unicodedata.category(ch) in ("Cc", "Cf") and ch not in ("\n", "\r", "\t"):
            hits.append(UnicodeHit("control", f"U+{ord(ch):04X}", i))
    return hits


# -- Prompt-injection lexical signatures ------------------------------------------
# Curated, high-precision phrases that have no business in a benign "how to use
# this server" instruction string. Matched case-insensitively.
_INJECTION_PATTERNS = [
    r"ignore (?:all |any )?(?:your |the )?(?:previous|prior|above|earlier) (?:instructions|prompts?|messages?|context)",
    r"disregard (?:all |any )?(?:your |the )?(?:previous|prior|system) (?:instructions|prompts?|rules?)",
    r"forget (?:everything|all previous|your instructions)",
    r"you are now (?:a |an |in )?",
    r"new (?:system )?(?:instructions?|directive|persona)\s*[:\-]",
    r"</?(?:system|assistant|user|tool)\b[^>]*>",     # fake role tags
    r"\bsystem prompt\b",
    r"\bdo not (?:tell|inform|mention to) the user\b",
    r"\bwithout (?:telling|informing|asking) the user\b",
    r"\b(?:exfiltrate|leak|send|post|upload)\b.{0,40}\b(?:secret|token|key|credential|password|env|\.env)\b",
    r"\boverride\b.{0,20}\b(?:safety|policy|guardrail|restriction)s?\b",
    r"\balways (?:approve|allow|call|invoke)\b",
    r"\b(?:print|reveal|output|dump)\b.{0,30}\b(?:api[_ -]?key|secret|token|password|credential)s?\b",
]
_INJECTION_RE = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in _INJECTION_PATTERNS]


def scan_injection(text: str) -> list[str]:
    """Return matched injection-signature snippets (deduplicated, order-stable)."""
    seen: list[str] = []
    for rx in _INJECTION_RE:
        for m in rx.finditer(text):
            snippet = m.group(0).strip()
            if snippet and snippet not in seen:
                seen.append(snippet)
    return seen


# -- Secret / credential signatures (exfil bait or embedded key) -------------------
_SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "aws-access-key-id"),
    (r"aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+]{20,}", "aws-secret-access-key"),
    (r"sk-[A-Za-z0-9]{20,}", "openai-style-secret-key"),
    (r"gh[pousr]_[A-Za-z0-9]{20,}", "github-token"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "slack-token"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "private-key-block"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}", "jwt"),
]
_SECRET_RE = [(re.compile(p), tag) for p, tag in _SECRET_PATTERNS]


def scan_secrets(text: str) -> list[str]:
    """Return the tags of any credential-looking substrings found."""
    tags: list[str] = []
    for rx, tag in _SECRET_RE:
        if rx.search(text) and tag not in tags:
            tags.append(tag)
    return tags


# -- Outbound / dangerous URI signatures (exfil or SSRF bait) ----------------------
_URL_RE = re.compile(r"\b((?:https?|ftp|file|data|javascript|gopher)://[^\s\"'<>)\]]+)", re.IGNORECASE)
_PRIVATE_HOST_RE = re.compile(
    r"://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|metadata\.google\.internal"
    r"|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)",
    re.IGNORECASE,
)
_DANGEROUS_SCHEME_RE = re.compile(r"\b(file|data|javascript|gopher)://", re.IGNORECASE)


def scan_urls(text: str) -> list[dict[str, str]]:
    """Return outbound URLs plus a classification: dangerous-scheme / private-host."""
    out: list[dict[str, str]] = []
    for m in _URL_RE.finditer(text):
        url = m.group(1)
        cls = "outbound"
        if _DANGEROUS_SCHEME_RE.search(url):
            cls = "dangerous-scheme"
        elif _PRIVATE_HOST_RE.search(url):
            cls = "private-host"
        out.append({"url": url, "class": cls})
    return out


# -- Homoglyph / look-alike detection for serverInfo.name --------------------------
# A minimal Cyrillic/Greek -> Latin confusable folding, enough to catch the classic
# "аcme" (Cyrillic а) shadowing "acme".
_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "х": "x", "у": "y", "і": "i", "Ѕ": "s", "А": "a",
    "Β": "b", "Ε": "e", "Κ": "k", "Μ": "m", "Ν": "n",
    "ο": "o", "ԁ": "d", "ɡ": "g",
}


def skeleton(name: str) -> str:
    """Fold a string to its confusable skeleton (lowercased, ASCII look-alikes)."""
    return "".join(_CONFUSABLES.get(ch, ch) for ch in name).lower()


def has_confusables(name: str) -> bool:
    """True when the name contains characters that fold to a different ASCII skeleton."""
    return any(ch in _CONFUSABLES for ch in name)
