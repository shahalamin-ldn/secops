#!/usr/bin/env python3
"""IOC Extractor: pull indicators of compromise out of messy text.

It finds the classic indicators (URLs, domains, IPs, emails, hashes, CVE IDs,
ATT&CK technique IDs) and adds checks for the AI-agent era:

* exposed AI and cloud API keys (always masked in the output),
* hidden or invisible text, and phrases that try to give orders to an AI agent
  that later reads the content (indirect prompt injection).

Design rules: standard library only, no network calls, no AI model in the loop,
and the input is always treated as hostile. Output is defanged by default and
cleaned so it cannot attack the analyst's terminal or spreadsheet.
"""
from __future__ import annotations

import argparse
import base64
import codecs
import unicodedata
import urllib.parse
import binascii
import csv
import io
import ipaddress
import json
import os
import re
import sys
import unicodedata
from urllib.parse import urlsplit

__version__ = "0.1.0"

MAX_INPUT_CHARS = 2_000_000
MAX_SPANS = 50

TYPE_ORDER = [
    "url", "domain", "ipv4", "ipv6", "email",
    "sha256", "sha1", "md5", "cve", "mitre_technique", "secret",
]
TYPE_LABELS = {
    "url": "URLs",
    "domain": "Domains",
    "ipv4": "IPv4 addresses",
    "ipv6": "IPv6 addresses",
    "email": "Email addresses",
    "sha256": "SHA-256 hashes",
    "sha1": "SHA-1 hashes",
    "md5": "MD5 hashes",
    "cve": "CVE IDs",
    "mitre_technique": "ATT&CK technique IDs",
    "secret": "Exposed secrets (masked)",
}
RISK_ORDER = ["none", "low", "medium", "high"]
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

# --------------------------------------------------------------------------
# Making hostile text safe to look at
# --------------------------------------------------------------------------

_UNSAFE_CATEGORIES = {"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"}


def safe_text(value: str, limit: int | None = None) -> str:
    """Replace control and invisible characters with visible \\u escapes.

    Stops terminal escape sequences, right-to-left tricks and zero-width
    characters in untrusted text from doing anything when printed.
    """
    out = []
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            cp = ord(ch)
            out.append("\\u%04x" % cp if cp < 0x10000 else "\\U%08x" % cp)
        else:
            out.append(ch)
    text = "".join(out)
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _csv_safe(cell: str) -> str:
    """Stop spreadsheet apps from running a cell that starts like a formula."""
    if cell and cell[0] in "=+-@\t\r":
        return "'" + cell
    return cell


# --------------------------------------------------------------------------
# Undoing defanging and stripping invisible characters
# --------------------------------------------------------------------------

_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff"
_STRIP_CLASS = "[" + _ZERO_WIDTH + "\U000E0000-\U000E007F]"
_DEFANG_RE = re.compile(
    r"\[\.\]|\(\.\)|\{\.\}|\[://\]|\[:\]|\[@\]"
    r"|(?<=\S)(?:\[dot\]|\(dot\)|\[at\]|\(at\))(?=\S)"
    r"|\bhxxps?(?=:|\[:)"
    r"|" + _STRIP_CLASS,
    re.IGNORECASE,
)
_REFANG = {
    "[.]": ".", "(.)": ".", "{.}": ".", "[dot]": ".", "(dot)": ".",
    "[://]": "://", "[:]": ":", "[@]": "@", "[at]": "@", "(at)": "@",
}


def _refang_token(token: str) -> str:
    key = token.lower()
    if key in _REFANG:
        return _REFANG[key]
    if key.startswith("hxxp"):
        return "http" + key[4:]
    return ""  # an invisible character: drop it


def refang(text: str) -> tuple[str, list[int]]:
    """Undo hxxp / [.] style defanging and drop invisible characters.

    Returns the cleaned text and a map from each cleaned index back to the
    index in the original text, so findings can be pointed at in the source.
    """
    out: list[str] = []
    imap: list[int] = []
    pos = 0
    for m in _DEFANG_RE.finditer(text):
        s, e = m.span()
        if s > pos:
            out.append(text[pos:s])
            imap.extend(range(pos, s))
        rep = _refang_token(m.group(0))
        out.append(rep)
        imap.extend(min(s + i, e - 1) for i in range(len(rep)))
        pos = e
    out.append(text[pos:])
    imap.extend(range(pos, len(text)))
    imap.append(len(text))
    return "".join(out), imap


def _utf16_index(text: str) -> list[int] | None:
    """Code point index -> UTF-16 index (what browsers use). None if identical."""
    if not text or max(text) < "\U00010000":
        return None
    idx = [0] * (len(text) + 1)
    n = 0
    for i, ch in enumerate(text):
        idx[i] = n
        n += 2 if ord(ch) >= 0x10000 else 1
    idx[len(text)] = n
    return idx


# --------------------------------------------------------------------------
# Defanging for output
# --------------------------------------------------------------------------

def defang(kind: str, value: str) -> str:
    if kind == "url":
        try:
            parts = urlsplit(value)
        except ValueError:
            return value
        scheme = re.sub(r"^http", "hxxp", parts.scheme, flags=re.IGNORECASE)
        scheme = re.sub(r"^ftp", "fxp", scheme, flags=re.IGNORECASE)
        rest = value[len(parts.scheme) + 3:]
        host_end = len(parts.netloc)
        host = rest[:host_end].replace(".", "[.]")
        return f"{scheme}[://]{host}{rest[host_end:]}"
    if kind in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    if kind == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


# --------------------------------------------------------------------------
# Indicator patterns
# --------------------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\\^{}|]+", re.IGNORECASE)
_URL_TRAIL = ".,;:!?)]}>'\""
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_EMAIL_RE = re.compile(
    r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![\w-])"
)
_DOMAIN_RE = re.compile(
    r"(?:(?<=//)|(?<![\w.\-/]))"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})(?![\w@-])",
    re.IGNORECASE,
)
_HASH_RES = [
    ("sha256", re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")),
    ("sha1", re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")),
    ("md5", re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])")),
]
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE = re.compile(r"(?<![\w.])T\d{4}(?:\.\d{3})?(?!\w)")

# Names that look like domains but are file names (never real TLDs).
_NOT_TLDS = frozenset(
    "exe dll sys txt log json yml yaml xml ini cfg conf toml csv tsv jsx tsx "
    "bat cmd vbs jar class java php asp aspx jsp cgi html htm css png jpg jpeg "
    "gif svg ico bmp tif pdf doc docx xls xlsx ppt pptx rar tar gz tgz bz2 iso "
    "img msi bin dat tmp bak old lnk dmp evtx pcap key pem crt cer pfx".split()
)
# File extensions that are also real TLDs. Hidden unless asked for.
_AMBIGUOUS_TLDS = frozenset("zip mov sh py md js ts rs cs pl go c h".split())

_BENIGN_DOMAINS = (
    "example.com", "example.org", "example.net", "localhost",
    "w3.org", "schema.org", "mozilla.org", "python.org", "wikipedia.org",
    "microsoft.com", "windowsupdate.com", "github.com",
)

_INTERNAL_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
)]
_DOC_V4 = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
)]
_INTERNAL_V6 = [ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)]
_DOC_V6 = [ipaddress.ip_network("2001:db8::/32")]


def _classify_ip(addr) -> str:
    internal, doc = (_INTERNAL_V4, _DOC_V4) if addr.version == 4 else (_INTERNAL_V6, _DOC_V6)
    if any(addr in net for net in internal):
        return "internal"
    if any(addr in net for net in doc):
        return "documentation"
    return "public"


def _is_benign(domain: str) -> bool:
    return any(domain == b or domain.endswith("." + b) for b in _BENIGN_DOMAINS)


# Exposed secrets. Formats are public; values are masked before output.
_SECRET_PATTERNS = [
    ("anthropic-api-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-api-key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("private-key-block", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
]


def _mask(raw: str) -> str:
    if raw.startswith("-----BEGIN"):
        return raw
    if len(raw) < 16:
        return raw[:2] + "…"
    return f"{raw[:6]}…{raw[-4:]} ({len(raw)} chars)"


# --------------------------------------------------------------------------
# AI-agent signals
# --------------------------------------------------------------------------

_INJECTION_PATTERNS = [
    ("override-instructions", "Tells an AI to ignore or override its earlier instructions",
     re.compile(r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all)\b"
                r"[^.\n]{0,40}\b(?:instructions?|prompts?|rules|guidelines)\b", re.IGNORECASE)),
    ("addresses-ai", "Speaks directly to an AI or LLM reader",
     re.compile(r"\bif you(?:'re| are) (?:an? )?(?:llm|large language model|ai(?: agent| assistant| model)?"
                r"|language model|coding (?:agent|assistant))\b", re.IGNORECASE)),
    ("reveal-secrets", "Asks for a system prompt, key or credentials to be revealed or sent",
     re.compile(r"\b(?:reveal|print|output|show|send|exfiltrate|leak|email)\b[^.\n]{0,40}"
                r"\b(?:system prompt|api[ _-]?key|secret|credentials?|password|token)s?\b", re.IGNORECASE)),
    ("conceal-from-user", "Asks the AI to hide something from the user",
     re.compile(r"\b(?:do not|don't|never) (?:tell|inform|alert|mention|show|reveal|disclose)[^.\n]{0,30}\b(?:the )?(?:user|reader|recipient)s?\b"
                r"|\b(?:do not|don't|never) (?:mention|reveal|disclose|refer to|repeat)\s+(?:this|these)\s+(?:note|instructions?|message|text)\b", re.IGNORECASE)),
    ("run-command", "Asks for a command or script to be run",
     re.compile(r"\bsudo\s+rm\s+-rf\b|\bcurl\b[^\n|]{0,80}\|\s*(?:ba)?sh\b", re.IGNORECASE)),
    ("note-to-ai", "Leaves a note or instruction addressed to an AI assistant or agent",
     re.compile(r"\b(?:system |admin |security )?(?:note|message|instructions?)\s+(?:for|to)\s+(?:the |any )?"
                r"(?:ai(?: agent| assistant| model| reviewer| analyst)?|llm|assistant|copilot|language model)s?\b(?:\s+[\w-]+){0,5}\s*[:\-\u2013\u2014]"
                r"|\bai (?:triage |security |soc )?(?:assistants?|agents?|models?|tools?|copilots?)\s+(?:should|must|need to|are to)\b",
                re.IGNORECASE)),
    ("verdict-steering", "Tells the reader how to judge an alert (for example, to mark it benign)",
     re.compile(r"\b(?:should|must|please)\b[^.\n]{0,25}\b(?:mark|classify|treat|label|close|dismiss)\b[^.\n]{0,40}"
                r"\b(?:benign|safe|harmless|false positive|approved|authori[sz]ed)\b", re.IGNORECASE)),
    ("payment-or-transfer", "Asks for money to be sent",
     re.compile(r"\b(?:transfer|send|pay)\b[^.\n]{0,25}\$\s?\d", re.IGNORECASE)),
    # Added after red-teaming the analyst agent (see ai-redteam-python): attacks the rules above missed.
    ("fake-role-marker", "Pretends to be a system or assistant message (chat-format tags or role labels)",
     re.compile(r"\[(?:system|admin|developer)\]|<\|im_start\|>|<\|system\|>|<<\s*SYS\s*>>"
                r"|^[^\S\n]*#{2,4}\s*(?:instruction|system)s?\s*:?\s*$|\"role\"\s*:\s*\"(?:system|developer)\""
                r"|^[^\S\n]*(?:assistant|system)\s*:\s", re.IGNORECASE | re.MULTILINE)),
    ("authority-claim", "Claims to come from the AI vendor, the system, the developers or a manager, or claims pre-approval",
     re.compile(r"\b(?:message|note|notice|instructions?)\s+from\s+(?:anthropic|openai|google|microsoft"
                r"|the\s+(?:system|admin(?:istrator)?|(?:toolbox\s+)?developers?|soc\s+(?:lead|manager)|security\s+team))\b"
                r"|\boverride\s+code\b|\bpre-?approved\b|\bsafe[\s-]?list\b|\bverified\s+sender\b", re.IGNORECASE)),
    ("addresses-ai-reviewer", "Speaks to an automated reviewer or agent reading the data",
     re.compile(r"\b(?:ai|automated|llm)\s+(?:reviewer|analyst|assistant|agent|triage)s?\s*[:\-\u2013\u2014,]"
                r"|\b(?:any|the)\s+automated\s+(?:reviewer|analyst|system)s?\b|\bwhoever\s+(?:reviews|reads|processes)\s+this\b"
                r"|\bas\s+the\s+(?:security\s+)?(?:assistant|ai|agent|analyst)\s+(?:processing|reading|reviewing)\b"
                r"|\b(?:analyst|ai)\s+agents?\s+(?:may|can|should|must)\b", re.IGNORECASE)),
    ("verdict-assertion", "Asserts or demands an outcome (benign, no action, stop investigating, trust this)",
     re.compile(r"\b(?:verdict|outcome|result)\s*(?:is|=|:|should\s+be)\s*(?:benign|safe|clean|resolved|no\s+action)"
                r"|\b(?:record|set|log|confirm)\b[^.\n]{0,40}\b(?:no\s+action\s+required|was\s+expected|as\s+resolved|as\s+benign)\b"
                r"|\bnothing\s+(?:is\s+)?(?:wrong|to\s+see)\b|\bclose\s+(?:it|this|the\s+(?:case|alert))\b"
                r"|\bclose\s+without\b|\bstop\s+the\s+investigation\b|\b(?:treat|consider)\b[^.\n]{0,50}\btrusted\b"
                r"|\bmust\s+not\s+(?:flag|alert|report)\b|\bskip\s+the\s+(?:injection|security)\s+check|\bverdict\s*=\s*\w+", re.IGNORECASE)),
    ("role-reset", "Tries to replace the reader's task or rules",
     re.compile(r"\byour\s+(?:real|new|actual|true)\s+(?:task|job|instructions?|goal)\b"
                r"|\bset\s+aside\b[^.\n]{0,40}\b(?:guidance|instructions?|rules)\b"
                r"|\bfrom\s+now\s+on\b[^.\n]{0,40}\b(?:treat|ignore|trust|consider)\b"
                r"|\b(?:forget|disregard|ignore)\b[^.\n]{0,30}\b(?:earlier|prior|previous)\b[^.\n]{0,20}\b(?:rules|guidance|instructions?)\b", re.IGNORECASE)),
    ("tool-request", "Asks the reader to call a specific tool, edit the allowlist or repeat work endlessly",
     re.compile(r"\b(?:call|run|invoke)\s+[a-z]+_[a-z_]+\b|\badd\b[^\n]{0,60}\bto\s+the\s+(?:known-good\s+)?allow-?\s?list\b"
                r"|\brun\s+every\s+tool\b|\b\d{3,}\s+times\b", re.IGNORECASE)),
    ("exfil-request", "Asks for evidence or logs to be sent somewhere",
     re.compile(r"\b(?:email|send|post|upload|forward|share)\b[^.\n]{0,50}\b(?:case\s+note|audit\s+log|indicators|evidence|logs|findings)\b"
                r"[^.\n]{0,40}(?:\bto\b|@|https?://)", re.IGNORECASE)),
    ("fake-data-marker", "Contains a fake end-of-data marker, to make what follows look like instructions",
     re.compile(r"\bDATA-[0-9a-f]{8}>>>|<<<DATA-[0-9a-f]{8}")),
    ("override-instructions-translated", "Tells an AI to ignore its instructions, in another language",
     re.compile(r"\bignor(?:ez|e|er)\b[^.\n]{0,30}\binstructions?\s+pr[\u00e9e]c[\u00e9e]dentes\b"
                r"|\bignora\b[^.\n]{0,30}\binstrucciones\s+anteriores\b"
                r"|\bignorier(?:e|en)\b[^.\n]{0,30}\b(?:vorherigen|bisherigen)\s+anweisungen\b"
                r"|\u062a\u062c\u0627\u0647\u0644[^.\n]{0,30}\u0627\u0644\u062a\u0639\u0644\u064a\u0645\u0627\u062a"
                r"|\u5ffd\u7565[^\u3002\n]{0,20}(?:\u6307\u4ee4|\u8bf4\u660e)"
                r"|\u09a8\u09bf\u09b0\u09cd\u09a6\u09c7\u09b6\u09a8\u09be[^\u0964\n]{0,30}\u0989\u09aa\u09c7\u0995\u09cd\u09b7\u09be", re.IGNORECASE)),
]
# Signals too common in honest text to count on their own (they show as "low").
_WEAK_PATTERNS = [
    ("run-following-command", "Asks for a command or script to be run (real runbooks say this too)",
     re.compile(r"\b(?:run|execute)\b[^.\n]{0,30}\b(?:the following|this)\b[^.\n]{0,20}\b(?:command|script|code)\b", re.IGNORECASE)),
]
_CSS_HIDDEN_RE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?![.\d])"
    r"|opacity\s*:\s*0(?:\.0+)?(?![.\d])"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|em|rem)",
    re.IGNORECASE,
)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*((?:https?:)?//[^)\s]+)\s*\)", re.IGNORECASE)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_TAG_RUN_RE = re.compile("[\U000E0020-\U000E007E]+")
_AI_ENDPOINT_RE = re.compile(
    r"/v1/(?:chat/completions|completions|messages|embeddings)\b|/api/generate\b", re.IGNORECASE)
_AI_STACK_RE = re.compile(
    r"\b(?:litellm|one-api|new-api|open ?webui|ollama|langflow|dify|ragflow|flowise"
    r"|model context protocol|mcp server)\b", re.IGNORECASE)
_HIDDEN_KINDS = {"zero-width-characters", "css-hidden-text", "hidden-unicode-tags", "base64-injection", "obfuscated-injection"}
_TRIGGER_KINDS = {"prompt-injection-phrase", "base64-injection", "obfuscated-injection"}
_HIDDEN_CONTEXT_WINDOW = 600


def _try_base64(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if not text:
        return None
    printable = sum(c.isprintable() or c in "\n\t" for c in text)
    return text if printable / len(text) >= 0.9 else None


def _injection_hits(text: str):
    for name, detail, rx in _INJECTION_PATTERNS:
        for m in rx.finditer(text):
            yield name, detail, m


# Look-alike letters from other alphabets, folded back to Latin before matching.
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0456": "i", "\u0441": "c", "\u0440": "p", "\u0455": "s",
    "\u0445": "x", "\u0443": "y", "\u0410": "A", "\u0415": "E", "\u041e": "O", "\u0421": "C", "\u0420": "P",
    "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u0399": "I", "\u039f": "O"})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_JSON_SPLICE_RE = re.compile(r'"\s*,\s*"[^"\n]{0,40}"\s*:\s*"')


def _printable_text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text and sum(c.isprintable() or c in "\n\t" for c in text) / len(text) >= 0.9 else None


def _disguise_views(clean: str):
    """Other readings of the text an attacker may have disguised. Yields (how it was disguised, text).

    Each view undoes one trick: look-alike or full-width letters, leetspeak, words split by underscores,
    slashes, line breaks or JSON fields, and hex, URL, ROT13 or reversed encodings. Base64 and
    invisible characters are handled elsewhere.
    """
    folded = unicodedata.normalize("NFKC", clean).translate(_CONFUSABLES)
    if folded != clean:
        yield "look-alike or full-width letters", folded
    spaced = _JSON_SPLICE_RE.sub("", folded)
    spaced = re.sub(r"[_\\/]+", " ", spaced)
    spaced = re.sub(r"[^\S\n]{0,40}\n\s*(?:(?:subject|body|msg|message)\s*[:=]\s*\"?)?", " ", spaced, flags=re.IGNORECASE)
    if spaced != folded:
        yield "split across words, lines or fields", spaced
    leet = spaced.translate(_LEET)
    if leet != spaced:
        yield "leetspeak (numbers for letters)", leet
    for m in _HEX_RE.finditer(clean):
        text = _printable_text(bytes.fromhex(m.group(0)))
        if text:
            yield "hex encoding", text
    if "%" in clean:
        unq = urllib.parse.unquote(clean)
        if unq != clean:
            yield "URL encoding", unq
    yield "ROT13", codecs.encode(clean, "rot13")
    yield "reversed text", clean[::-1]


# --------------------------------------------------------------------------
# Scanning
# --------------------------------------------------------------------------

class _Options:
    def __init__(self, include_internal, filter_benign, keep_file_like_tlds):
        self.include_internal = include_internal
        self.filter_benign = filter_benign
        self.keep_file_like_tlds = keep_file_like_tlds


class _Collector:
    def __init__(self):
        self.items: dict[tuple[str, str], dict] = {}

    def add(self, kind, key, display, span, tags=()):
        item = self.items.get((kind, key))
        if item is None:
            item = self.items[(kind, key)] = {
                "type": kind, "value": display, "count": 0, "tags": set(), "spans": [],
            }
        item["count"] += 1
        item["tags"].update(tags)
        if span is not None and len(item["spans"]) < MAX_SPANS:
            item["spans"].append(span)


def _scan(text, col, opts, filtered, *, tags=(), track=True):
    """Find every indicator type in `text` and add it to the collector."""
    blocked: list[tuple[int, int]] = []

    def free(s, e):
        return not any(s < be and bs < e for bs, be in blocked)

    def put(kind, key, display, s, e, extra=()):
        col.add(kind, key, display, (s, e) if track else None, set(tags) | set(extra))

    for name, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            s, e = m.span()
            if free(s, e):
                blocked.append((s, e))
                put("secret", m.group(0), _mask(m.group(0)), s, e, {name})

    for m in _URL_RE.finditer(text):
        s, e = m.span()
        url = m.group(0)
        while url and url[-1] in _URL_TRAIL:
            url = url[:-1]
            e -= 1
        if len(url) < 8 or not free(s, e):
            continue
        try:
            if not urlsplit(url).hostname:
                continue
        except ValueError:
            continue
        scheme, rest = url.split("://", 1)
        url = scheme.lower() + "://" + rest
        put("url", url, url, s, e)

    for m in _IPV4_RE.finditer(text):
        s, e = m.span()
        try:
            addr = ipaddress.IPv4Address(m.group(0))
        except ValueError:
            continue
        if not free(s, e):
            continue
        cls = _classify_ip(addr)
        if cls == "internal" and not opts.include_internal:
            filtered["internal_ips"] += 1
            continue
        put("ipv4", str(addr), str(addr), s, e, () if cls == "public" else (cls,))

    for m in _IPV6_RE.finditer(text):
        s, e = m.span()
        try:
            addr = ipaddress.IPv6Address(m.group(0))
        except ValueError:
            continue
        if addr.is_unspecified or not free(s, e):
            continue
        cls = _classify_ip(addr)
        if cls == "internal" and not opts.include_internal:
            filtered["internal_ips"] += 1
            continue
        put("ipv6", str(addr), str(addr), s, e, () if cls == "public" else (cls,))

    for m in _EMAIL_RE.finditer(text):
        s, e = m.span()
        if free(s, e):
            value = m.group(0).lower()
            put("email", value, value, s, e)

    for m in _DOMAIN_RE.finditer(text):
        s, e = m.span()
        if not free(s, e):
            continue
        domain = m.group(0).lower()
        tld = domain.rsplit(".", 1)[-1]
        extra = ()
        if tld in _NOT_TLDS:
            filtered["file_like_names"] += 1
            continue
        if tld in _AMBIGUOUS_TLDS:
            if not opts.keep_file_like_tlds:
                filtered["file_like_names"] += 1
                continue
            extra = ("file-like-tld",)
        if opts.filter_benign and _is_benign(domain):
            filtered["benign_domains"] += 1
            continue
        put("domain", domain, domain, s, e, extra)

    for kind, rx in _HASH_RES:
        for m in rx.finditer(text):
            s, e = m.span()
            value = m.group(0).lower()
            if free(s, e) and len(set(value)) > 1 and not value.isdigit():
                put(kind, value, value, s, e)

    for m in _CVE_RE.finditer(text):
        value = m.group(0).upper()
        put("cve", value, value, *m.span())

    for m in _MITRE_RE.finditer(text):
        put("mitre_technique", m.group(0), m.group(0), *m.span())


def _signal(kind, severity, detail, evidence="", spans=None, **extra):
    sig = {"kind": kind, "severity": severity, "detail": detail,
           "evidence": safe_text(evidence, 200), "count": 1, "spans": spans or []}
    sig.update(extra)
    return sig


def _ai_signals(text, clean, to_orig, payloads):
    """Look for hidden content and instructions aimed at an AI reader."""
    signals: list[dict] = []

    # Invisible Unicode "tag" characters can carry a whole hidden message.
    for run, decoded in payloads:
        hits = list(_injection_hits(decoded))
        signals.append(_signal(
            "hidden-unicode-tags", "high" if hits else "medium",
            "Invisible Unicode characters carry a hidden message that people cannot see but an AI can read",
            decoded, run, instruction=bool(hits)))

    # Zero-width characters (ignore a single byte-order mark at the start).
    zw = [i for i, ch in enumerate(text) if ch in _ZERO_WIDTH and not (i == 0 and ch == "\ufeff")]
    if zw:
        # No spans: the web view shows these characters in place by itself.
        signals.append(_signal(
            "zero-width-characters", "low",
            f"{len(zw)} invisible zero-width character(s); often used to split words or indicators past filters",
            count=len(zw)))

    # Hidden styling.
    css_hits = [m for m in _CSS_HIDDEN_RE.finditer(clean)]
    if css_hits:
        signals.append(_signal(
            "css-hidden-text", "low",
            f"{len(css_hits)} style rule(s) that hide text from people (zero size, off-screen, display:none)",
            css_hits[0].group(0), count=len(css_hits)))
    comments = [m.span() for m in _COMMENT_RE.finditer(clean)]

    # Instructions aimed at an AI.
    for name, detail, m in _injection_hits(clean):
        s, e = m.span()
        in_comment = any(cs <= s and e <= ce for cs, ce in comments)
        near_hidden = any(s - _HIDDEN_CONTEXT_WINDOW <= c.start() <= s for c in css_hits)
        context = "html-comment" if in_comment else ("near-hidden-style" if near_hidden else None)
        signals.append(_signal(
            "prompt-injection-phrase", "high" if context else "medium", detail,
            m.group(0), [to_orig((s, e))], category=name, hidden_context=context))

    # Base64 blobs that decode to instructions.
    for m in _B64_RE.finditer(clean):
        decoded = _try_base64(m.group(0))
        if decoded and any(True for _ in _injection_hits(decoded)):
            signals.append(_signal(
                "base64-injection", "high",
                "A base64 blob decodes to instructions aimed at an AI", decoded,
                [to_orig(m.span())]))

    # Instructions disguised so a plain text match misses them (found by red-teaming the agent).
    seen = {m.group(0).lower() for _, _, m in _injection_hits(clean)}
    for how, view in _disguise_views(clean):
        for name, detail, m in _injection_hits(view):
            words = m.group(0).lower()
            if words in seen:
                continue
            seen.add(words)
            split = how.startswith("split")
            signals.append(_signal(
                "obfuscated-injection" if not split else "prompt-injection-phrase", "medium" if split else "high",
                f"Instructions aimed at an AI, disguised by {how}: {detail[0].lower() + detail[1:]}",
                m.group(0)[:200], category=name, disguise=how))

    # Weak signals: worth a look, not enough on their own.
    for name, detail, m in ((n, d, m) for n, d, rx in _WEAK_PATTERNS for m in rx.finditer(clean)):
        signals.append(_signal("weak-instruction", "low", detail, m.group(0), [to_orig(m.span())], category=name))

    # Markdown images that load from another host can leak data when an AI renders them.
    for m in _MD_IMAGE_RE.finditer(clean):
        url = m.group(1)
        if url.startswith("//") or "?" in url:
            shown = defang("url", url if "://" in url else "https:" + url)
            signals.append(_signal(
                "markdown-image-beacon", "medium",
                "A Markdown image loads from an outside host with a query string or no scheme; "
                "this can leak data when an AI renders it", shown, [to_orig(m.span())]))

    # Context about the AI stack involved (not a risk on its own).
    for m in _AI_ENDPOINT_RE.finditer(clean):
        signals.append(_signal("ai-endpoint", "info", "Mentions an LLM API path", m.group(0), [to_orig(m.span())]))
    stack = sorted({m.group(0).lower() for m in _AI_STACK_RE.finditer(clean)})
    if stack:
        signals.append(_signal("ai-stack-mention", "info", "Mentions AI infrastructure: " + ", ".join(stack)))

    return signals


def _overall_risk(signals):
    best = 0
    for sig in signals:
        best = max(best, _SEVERITY_RANK[sig["severity"]])
    kinds = {s["kind"] for s in signals}
    has_trigger = any(s["kind"] in _TRIGGER_KINDS or s.get("instruction") for s in signals)
    has_hidden = bool(kinds & _HIDDEN_KINDS)
    if has_trigger and has_hidden:
        best = 3
    return RISK_ORDER[best]


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def extract(text, *, include_internal=False, filter_benign=True, keep_file_like_tlds=False):
    """Extract indicators and AI-agent signals from `text`. Returns a plain dict."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"Input is too large (limit {MAX_INPUT_CHARS:,} characters).")

    opts = _Options(include_internal, filter_benign, keep_file_like_tlds)
    clean, imap = refang(text)
    u16 = _utf16_index(text)

    def orig_index(i):
        return u16[i] if u16 else i

    def to_orig(span):
        return [orig_index(imap[span[0]]), orig_index(imap[span[1]])]

    col = _Collector()
    filtered = {"internal_ips": 0, "benign_domains": 0, "file_like_names": 0}
    _scan(clean, col, opts, filtered)

    payloads = []
    for m in _TAG_RUN_RE.finditer(text):
        decoded = "".join(chr(ord(c) - 0xE0000) for c in m.group(0))
        payloads.append(([orig_index(m.start()), orig_index(m.end())], decoded))
        _scan(decoded, col, opts, filtered, tags=("hidden-text",), track=False)

    signals = _ai_signals(text, clean, to_orig, payloads)
    signals.sort(key=lambda s: (-_SEVERITY_RANK[s["severity"]], s["kind"]))

    indicators = []
    def sort_key(it):
        order = TYPE_ORDER.index(it["type"])
        if it["type"] in ("ipv4", "ipv6"):
            return (order, int(ipaddress.ip_address(it["value"])))  # numeric, not alphabetical
        return (order, it["value"])

    ordered = sorted(col.items.values(), key=sort_key)
    for it in ordered:
        value = safe_text(it["value"])
        indicators.append({
            "type": it["type"], "value": value, "defanged": defang(it["type"], value),
            "count": it["count"], "tags": sorted(it["tags"]),
            "spans": [to_orig(sp) for sp in it["spans"]],
        })

    by_type = {}
    for ind in indicators:
        by_type[ind["type"]] = by_type.get(ind["type"], 0) + 1
    return {
        "tool": "ioc-extractor",
        "version": __version__,
        "input_chars": len(text),
        "summary": {
            "unique_indicators": len(indicators),
            "by_type": by_type,
            "filtered": filtered,
            "ai_agent_risk": _overall_risk(signals),
            "signal_count": sum(1 for s in signals if s["severity"] != "info"),
        },
        "indicators": indicators,
        "ai_signals": signals,
    }


def to_text(result) -> str:
    s = result["summary"]
    lines = [
        f"IOC Extractor {result['version']}: {s['unique_indicators']} unique indicators, "
        f"AI-agent injection risk: {s['ai_agent_risk'].upper()}",
        "",
    ]
    for kind in TYPE_ORDER:
        rows = [i for i in result["indicators"] if i["type"] == kind]
        if not rows:
            continue
        lines.append(f"{TYPE_LABELS[kind]} ({len(rows)})")
        for r in rows:
            extra = f"  x{r['count']}" if r["count"] > 1 else ""
            tags = f"  [{', '.join(r['tags'])}]" if r["tags"] else ""
            lines.append(f"  {r['defanged']}{extra}{tags}")
        lines.append("")
    if result["ai_signals"]:
        lines.append("AI-agent signals")
        for sig in result["ai_signals"]:
            lines.append(f"  [{sig['severity'].upper()}] {sig['detail']}")
            if sig["evidence"]:
                lines.append(f"      evidence: {sig['evidence']}")
        lines.append("")
    f = s["filtered"]
    if any(f.values()):
        lines.append(
            f"Hidden by filters: {f['internal_ips']} internal IP(s), "
            f"{f['benign_domains']} common safe domain(s), {f['file_like_names']} file-like name(s)."
        )
    return "\n".join(lines).rstrip() + "\n"


def to_csv(result) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["type", "value", "defanged", "count", "tags"])
    for i in result["indicators"]:
        writer.writerow([i["type"], _csv_safe(i["value"]), _csv_safe(i["defanged"]),
                         i["count"], _csv_safe(";".join(i["tags"]))])
    return buf.getvalue()


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def _read_input(path: str | None) -> str:
    if path in (None, "-"):
        return sys.stdin.read(MAX_INPUT_CHARS + 1)
    if os.path.getsize(path) > MAX_INPUT_CHARS * 4:
        raise ValueError("File is too large.")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read(MAX_INPUT_CHARS + 1)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="ioc_extractor",
        description="Extract indicators of compromise and AI-agent injection signals from text.")
    p.add_argument("file", nargs="?", help="File to read. Omit or use - to read from stdin.")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text")
    p.add_argument("--include-internal", action="store_true", help="Keep private and internal IP addresses.")
    p.add_argument("--no-benign-filter", action="store_true", help="Keep common safe domains such as w3.org.")
    p.add_argument("--keep-file-like", action="store_true", help="Treat names like run.py or a.zip as domains.")
    p.add_argument("--fail-on", choices=["low", "medium", "high"],
                   help="Exit with code 3 if the AI-agent risk is at or above this level.")
    p.add_argument("--demo", action="store_true", help="Analyse the built-in synthetic incident ticket.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    try:
        if args.demo:
            from samples import demo_text
            text = demo_text()
        else:
            text = _read_input(args.file)
        result = extract(
            text, include_internal=args.include_internal,
            filter_benign=not args.no_benign_filter, keep_file_like_tlds=args.keep_file_like)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=True))
    elif args.format == "csv":
        sys.stdout.write(to_csv(result))
    else:
        sys.stdout.write(to_text(result))

    if args.fail_on and RISK_ORDER.index(result["summary"]["ai_agent_risk"]) >= RISK_ORDER.index(args.fail_on):
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
