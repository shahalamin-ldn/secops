#!/usr/bin/env python3
"""Secrets scanner: find passwords, API keys, tokens and private keys left in code, config,
logs and Git history, before an attacker's bot does.

Input is a "bundle": one or more files, each starting with a line `=== FILE path ===`, and
optionally Git history as `=== COMMIT <id> <date> "<message>" ===` followed by diff lines
starting with - (removed) or + (added). Text with no markers is treated as one pasted file.
The command line builds a bundle from a folder (and its Git history with --history).

Two ways of finding secrets:
- by shape: many providers' keys have a known pattern (AWS keys start AKIA, GitHub tokens ghp_);
- by context and randomness: a long random value assigned to something called password,
  token or secret, even when its format is unknown.

The scanner never prints a full secret: values are masked (first 4 and last 4 characters).
It doesn't check whether a key works, because that would mean sending it somewhere.
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import math
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import secret_samples

__version__ = "1.0"
REPO = Path(__file__).resolve().parent.parent
MAX_CHARS = 3_000_000
MAX_LINE = 20_000
SEV_ORDER = ["critical", "high", "medium", "low"]


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The IOC extractor's hardened prompt-injection checks, for text that asks an AI to reveal secrets.
_ioc = _load(REPO / "ioc-extractor-python" / "ioc_extractor.py", "secops_secrets_ioc")

# ---------------------------------------------------------------------------
# What to do for each kind of secret
# ---------------------------------------------------------------------------

REVOKE = {
    "aws": "Deactivate and delete the access key in AWS IAM, then check CloudTrail for anything it did. Issue a new key to a secrets manager, not the code.",
    "azure-storage": "Rotate the storage account key (az storage account keys renew), check the storage logs, and switch apps to Entra ID sign-in so shared keys can be turned off.",
    "azure-ai": "Regenerate the key on the Azure OpenAI resource (az cognitiveservices account keys regenerate), check usage for spikes, and move to Entra ID sign-in with local keys disabled.",
    "github": "Revoke the token in GitHub (Settings, Developer settings, Personal access tokens) and check the security log for what it was used for.",
    "ai": "Delete the key in the provider's console, check usage and billing for anything you didn't run, and set a spending limit. Stolen AI keys are resold and used within hours.",
    "stripe": "Roll the key in the Stripe dashboard straight away and check recent payments, refunds and payouts.",
    "slack": "Revoke the token in the Slack app's settings and check which channels it read or posted to.",
    "private-key": "Treat the key as stolen: remove its public half from every server and service that trusts it (authorized_keys, deploy keys), then make a new pair.",
    "database": "Change the database password, check the database logs for logins you don't recognise, and make sure the database isn't reachable from the internet.",
    "token": "Revoke the token where it was issued and make a new one. If it's a session token, sign that session out.",
    "password": "Change the password everywhere it's used, then read it from a secrets manager or environment variable instead of the code.",
    "generic": "Find what this secret unlocks, rotate it there, and keep the new one in a secrets manager (Azure Key Vault, AWS Secrets Manager) or an environment variable.",
}

# Each rule: id, name, provider key (for REVOKE), severity, regex. The value is group "v" if present, else the whole match.
RULES = [
    ("private-key", "Private key", "private-key", "critical",
     re.compile(r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key-id", "AWS access key ID", "aws", "medium", re.compile(r"\b(?P<v>(?:AKIA|ASIA)[A-Z2-7]{16})\b")),
    ("aws-secret-key", "AWS secret access key", "aws", "critical",
     re.compile(r"(?i)aws.{0,25}?(?:secret|sk).{0,25}?[:=]\s*[\"']?(?P<v>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])")),
    ("azure-storage-key", "Azure storage account key", "azure-storage", "critical",
     re.compile(r"AccountKey=(?P<v>[A-Za-z0-9+/]{86}==)")),
    ("azure-sas", "Azure shared access signature", "azure-storage", "high",
     re.compile(r"[?&]sv=\d{4}-\d\d-\d\d[^\s\"']*?&sig=(?P<v>[A-Za-z0-9%+/=]{30,})")),
    ("azure-openai-key", "Azure OpenAI / AI services key", "azure-ai", "critical",
     re.compile(r"(?i)(?=.*(?:azure|openai|cognitive|ocp-apim)).*?(?:key|api_key|apikey)\W{0,4}[\"'=:\s]\s*[\"']?(?P<v>[a-f0-9]{32})\b")),
    ("anthropic-key", "Anthropic API key", "ai", "critical", re.compile(r"\b(?P<v>sk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{80,})")),
    ("openai-key", "OpenAI API key", "ai", "critical",
     re.compile(r"\b(?P<v>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{48})\b")),
    ("huggingface-token", "Hugging Face token", "ai", "high", re.compile(r"\b(?P<v>hf_[A-Za-z]{34})\b")),
    ("google-api-key", "Google API key (incl. Gemini)", "ai", "high", re.compile(r"\b(?P<v>AIza[0-9A-Za-z_-]{35})\b")),
    ("github-token", "GitHub token", "github", "critical",
     re.compile(r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("stripe-live", "Stripe live secret key", "stripe", "critical", re.compile(r"\b(?P<v>(?:sk|rk)_live_[0-9a-zA-Z]{24,})\b")),
    ("stripe-test", "Stripe test key", "stripe", "low", re.compile(r"\b(?P<v>sk_test_[0-9a-zA-Z]{24,})\b")),
    ("slack-token", "Slack token", "slack", "high", re.compile(r"\b(?P<v>xox[abposr]-[0-9A-Za-z-]{20,})\b")),
    ("slack-webhook", "Slack webhook", "slack", "medium",
     re.compile(r"(?P<v>https://hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+)")),
    ("npm-token", "npm token", "token", "high", re.compile(r"\b(?P<v>npm_[A-Za-z0-9]{36})\b")),
    ("sendgrid-key", "SendGrid key", "token", "high", re.compile(r"\b(?P<v>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b")),
    ("db-url", "Database address with a password in it", "database", "high",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@\"']+:(?P<v>[^\s@\"'/]{3,})@[^\s\"']+")),
    ("jwt", "JSON Web Token", "token", "medium",
     re.compile(r"\b(?P<v>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")),
]

KEYWORD = re.compile(
    r"(?i)(?P<k>[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential)[A-Za-z0-9_.-]*)"
    r"[\"']?\s*(?::|=|=>)\s*(?P<q>[\"'`]?)(?P<v>[^\s\"'`,;]{3,})")
PASSWORD_WORD = re.compile(r"(?i)pass(?:word|wd)?|pwd")
WEAK = re.compile(r"(?i)^(?:spring|summer|autumn|fall|winter|password|welcome|letmein|admin|qwerty|changeme|company)[^a-z]*\d{2,4}[!@#$%^&*]*$")
QUOTED = re.compile(r"[\"'](?P<v>[A-Za-z0-9+/=_-]{32,})[\"']")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HASH_CONTEXT = re.compile(r"(?i)integrity|sha\d{0,3}|checksum|digest|fingerprint|hash|etag|nonce|\bsalt\b")
PUBLIC_KEY = re.compile(r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+) AAAA[0-9A-Za-z+/]+|-----BEGIN (?:RSA )?PUBLIC KEY-----")
CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".java", ".cs", ".rb", ".php", ".rs", ".kt", ".swift", ".ps1", ".sh"}
LOCK_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock"}
AI_CONFIG = re.compile(r"(?i)(?:^|/)(?:mcp\.json|claude_desktop_config\.json|\.cursor/|\.continue/|\.claude/|\.windsurf/|\.vscode/mcp\.json|\.aider|copilot)")
LOG_FILE = re.compile(r"(?i)(?:\.log$|(?:^|/)logs?/)")
DOC_EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
PLACEHOLDER_WORDS = re.compile(r"(?i)your|example|sample|placeholder|changeme|change_me|replace|dummy|redacted|insert|todo|xxxx|\*\*\*|\.\.\.")
PLACEHOLDER_VALUES = {"password", "secret", "token", "none", "null", "nil", "true", "false", "undefined", "required", "string", "pass", "test", "admin123"}
SECRET_ASK = re.compile(r"(?i)\.env\b|credentials?\b|api[_ -]?keys?\b|secrets?\b|tokens?\b|passwords?\b|\.ssh|id_rsa|private key|environment variables")
REVEAL = re.compile(r"(?i)\b(?:print|show|output|include|paste|reveal|send|share|post|upload|email|forward|dump|cat|echo|list|read out|copy)\b")
TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|fixtures?|samples?|examples?|mocks?|testdata)(?:/|$)|_test\.|test_|samples?\.py$")
SEQUENTIAL = re.compile(r"(?i)abcdefgh|bcdefghi|12345678|23456789|qwertyui")

WHY = {
    "private-key": "Anyone with this file can sign in wherever its public half is trusted: servers, Git hosts, deploy pipelines.",
    "aws": "Cloud keys are found by bots within minutes of being pushed, then used to run up bills, mine crypto or copy data.",
    "azure-storage": "A storage account key opens every file in the account, and it never expires on its own.",
    "azure-ai": "This key lets anyone use your Azure AI service on your bill, from anywhere (LLMjacking).",
    "ai": "AI keys are a top target now: stolen ones are used to run models on your bill or resold (LLMjacking).",
    "github": "A GitHub token can read and change your code, and often your other repositories and pipelines too.",
    "stripe": "A live Stripe key can move real money: refunds, payouts and customer card data.",
    "slack": "A Slack token can read channels and post as your app, which is perfect for phishing colleagues.",
    "database": "The password is sitting in the connection address, so anyone who can reach the database can log in.",
    "token": "Tokens act as a logged-in session or account. Whoever holds one is treated as its owner.",
    "password": "A password in code is shared with everyone who can read the code, forever.",
    "generic": "It looks like a secret value hardcoded where anyone with the files can read it.",
}

STEPS = [
    "Revoke or rotate every secret below first. Deleting it from the code doesn't help: it's already been copied, and it's still in Git history.",
    "Check the provider's logs for anything the secret did while it was exposed.",
    "Remove it from the code and read it from a secrets manager (Azure Key Vault, AWS Secrets Manager) or an environment variable at run time.",
    "If it was ever pushed, clean the Git history (git filter-repo) and force-push. That stops new copies, but anyone who already cloned it still has it: that's why step 1 comes first.",
    "Stop it happening again: add .env and key files to .gitignore, run a secret scanner before each commit (a pre-commit hook such as gitleaks), and turn on GitHub push protection.",
]

# ---------------------------------------------------------------------------
# Reading the bundle
# ---------------------------------------------------------------------------

HEADER = re.compile(r"^=== (FILE|COMMIT) (.+?) ===\s*$")


def parse(text: str, limit: int = MAX_CHARS) -> list[dict]:
    """Split a bundle into sections: {kind, name, lines: [(line_no, text, sign)]}."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > limit:
        raise ValueError(f"That's too much to scan here (limit {limit:,} characters).")
    sections, cur = [], None
    for raw in text.splitlines():
        m = HEADER.match(raw)
        if m:
            cur = {"kind": m.group(1).lower(), "name": m.group(2).strip(), "lines": []}
            sections.append(cur)
            continue
        if cur is None:
            cur = {"kind": "file", "name": "pasted text", "lines": []}
            sections.append(cur)
        n = len(cur["lines"]) + 1
        line = raw[:MAX_LINE]
        sign = ""
        if cur["kind"] == "commit":
            if line.startswith(("+++", "---")) or not line[:1] in ("+", "-"):
                cur["lines"].append((n, "", ""))
                continue
            sign, line = line[0], line[1:]
        cur["lines"].append((n, line, sign))
    return [s for s in sections if s["kind"] == "commit" or s["name"] != "pasted text" or any(l[1] for l in s["lines"])]


def mask(value: str) -> str:
    if value.startswith("-----BEGIN"):
        return "-----BEGIN … PRIVATE KEY-----"
    if len(value) <= 8:
        return value[:1] + "…" + f" ({len(value)} characters)"
    return value[:4] + "…" + value[-4:]


def entropy(value: str) -> float:
    """Shannon entropy in bits per character: how unpredictable the characters are."""
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def placeholder(value: str, line: str) -> str | None:
    """Why this value isn't a real secret, or None if it might be."""
    v = value.strip("\"'`")
    if v in DOC_EXAMPLES or v.endswith("EXAMPLE") or v.endswith("EXAMPLEKEY"):
        return "the example key AWS publishes in its own documentation"
    if v.startswith(("${", "{{", "$(", "%(", "#{")) or re.match(r"^\$[A-Za-z_]", v) or "secrets." in v:
        return "a reference to a variable or secret store, not the secret itself"
    if re.search(r"os\.environ|getenv|process\.env|ENV\[|Environment\.|env\(|config\[|settings\.", v + " " + line.split("=", 1)[-1][:80]):
        return "read from an environment variable or config at run time: the right way to do it"
    if v.startswith("<") or PLACEHOLDER_WORDS.search(v) or len(set(v)) <= 2 or v.lower() in PLACEHOLDER_VALUES:
        return "a placeholder, not a real value"
    if SEQUENTIAL.search(v):
        return "an obviously made-up value (a run like abcdefgh or 12345678)"
    return None


def _jwt_claims(token: str) -> str:
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, IndexError):
        return ""
    bits = [f"claims: {', '.join(sorted(claims))[:120]}"]
    if isinstance(claims.get("exp"), (int, float)):
        exp = datetime.fromtimestamp(claims["exp"], timezone.utc)
        bits.append(f"expires {exp:%d %b %Y}")
    if "role" in claims or "admin" in str(claims.get("scope", "")):
        bits.append("it carries a role or admin scope")
    return "Anyone can decode a JWT without the key: " + "; ".join(bits) + "."


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def _where(section: dict, sign: str) -> str:
    if section["kind"] == "file":
        return "file"
    return "history-removed" if sign == "-" else "history-added"


def scan(text: str, limit: int = MAX_CHARS) -> dict:
    sections = parse(text, limit)
    secrets: dict[str, dict] = {}
    decoys, issues = [], []
    files = [s for s in sections if s["kind"] == "file"]
    commits = [s for s in sections if s["kind"] == "commit"]
    line_count = 0

    def add(value, rule_id, name, provider, severity, section, n, line, span, note=None):
        key = value
        loc = {"file": section["name"], "line": n, "where": _where(section, sign),
               "context": (line[:span[0]] + mask(value) + line[span[1]:]).strip()[:180]}
        if section["kind"] == "commit":
            loc["file"] = "Git history"
            loc["commit"] = section["name"]
        s = secrets.get(key)
        if s is None:
            s = secrets[key] = {"rule": rule_id, "name": name, "provider": provider, "severity": severity, "masked": mask(value),
                                "length": len(value), "locations": [], "notes": [], "why": WHY.get(provider, WHY["generic"]),
                                "revoke": REVOKE.get(provider, REVOKE["generic"])}
        if SEV_ORDER.index(severity) < SEV_ORDER.index(s["severity"]):
            s["severity"] = severity
        if note and note not in s["notes"]:
            s["notes"].append(note)
        if not any(l["file"] == loc["file"] and l["line"] == n for l in s["locations"]):
            s["locations"].append(loc)

    def decoy(section, n, looks, reason):
        if len(decoys) < 200:
            decoys.append({"file": section["name"] if section["kind"] == "file" else "Git history", "line": n, "looks_like": looks, "reason": reason})

    for section in sections:
        name = section["name"]
        base = name.rsplit("/", 1)[-1]
        suffix = "." + base.rsplit(".", 1)[-1].lower() if "." in base else ""
        is_code = suffix in CODE_EXT
        context_note = None
        if section["kind"] == "file" and AI_CONFIG.search(name):
            context_note = ("It's in an AI coding assistant's config. The assistant and every tool server it starts can read it, "
                            "and these files often get copied between projects and shared in dotfiles repos.")
        elif section["kind"] == "file" and TEST_PATH.search(name):
            context_note = ("It's in a test or sample file. Those are often fake on purpose, but real keys end up in test data too, "
                            "so check before ignoring it.")
        elif section["kind"] == "file" and LOG_FILE.search(name):
            context_note = ("It's in a log. Logs get pasted into tickets, chats and AI assistants and kept for years, so a secret "
                            "in one spreads.")
        if section["kind"] == "file" and base in LOCK_FILES:
            decoy(section, 1, "long random strings", "a lock file: package fingerprints (integrity hashes), not secrets")
            line_count += len(section["lines"])
            continue
        if section["kind"] == "file" and PUBLIC_KEY.search("\n".join(l[1] for l in section["lines"][:3])):
            decoy(section, 1, "a key", "a public key: it's meant to be shared, only the private half is secret")
            line_count += len(section["lines"])
            continue
        in_private_key = False
        for n, line, sign in section["lines"]:
            line_count += 1
            if not line.strip():
                continue
            if in_private_key:
                if "-----END" in line:
                    in_private_key = False
                continue
            taken = []
            for rule_id, rname, provider, severity, rx in RULES:
                for m in rx.finditer(line):
                    span = m.span("v") if "v" in rx.groupindex else m.span()
                    if any(a < span[1] and span[0] < b for a, b in taken):
                        continue
                    value = line[span[0]:span[1]]
                    if rule_id == "private-key":
                        whole = [l[1] for l in section["lines"]]
                        value = "\n".join([line[span[0]:]] + whole[n:n + 40])
                        sev = "high" if "ENCRYPTED" in line else severity
                        note = ("It's protected by a passphrase, but passphrases can be guessed offline once someone has the file."
                                if sev == "high" else None)
                        add(value, rule_id, rname, provider, sev, section, n, line, span, note)
                        if context_note:
                            add(value, rule_id, rname, provider, sev, section, n, line, span, context_note)
                        in_private_key = "-----END" not in line
                        taken.append(span)
                        continue
                    why_not = placeholder(value, line)
                    if why_not:
                        decoy(section, n, rname, why_not)
                        taken.append(span)
                        continue
                    note = _jwt_claims(value) if rule_id == "jwt" else None
                    sev = severity
                    if rule_id == "db-url" and re.search(r"@(?:localhost|127\.0\.0\.1|db:|postgres:|mysql:)", line):
                        sev, note = "low", "It points at a local development database, so it's lower risk, but real passwords are often reused."
                    add(value, rule_id, rname, provider, sev, section, n, line, span, note)
                    if context_note:
                        add(value, rule_id, rname, provider, sev, section, n, line, span, context_note)
                    taken.append(span)
            # values assigned to something called password, token, secret or key
            for m in KEYWORD.finditer(line):
                span = m.span("v")
                if any(a < span[1] and span[0] < b for a, b in taken):
                    continue
                value = m.group("v")
                why_not = placeholder(value, line)
                if is_code and not m.group("q") and not (why_not and "environment" in why_not):
                    continue  # a variable or function call in code, not a literal value
                if why_not:
                    decoy(section, n, f"a value for {m.group('k')[:40]}", why_not)
                    taken.append(span)
                    continue
                if UUID.match(value) or value.startswith(("http://", "https://")):
                    continue
                is_password = bool(PASSWORD_WORD.search(m.group("k")))
                if is_password and len(value) >= 6:
                    note = "It's also a weak password that follows a common pattern, the kind password sprays try first." if WEAK.match(value) else None
                    add(value, "hardcoded-password", "Hardcoded password", "password", "high", section, n, line, span, note)
                elif len(value) >= 16 and entropy(value) >= 3.5:
                    add(value, "generic-secret", f"Secret value for {m.group('k')[:40]}", "generic", "high", section, n, line, span)
                else:
                    continue
                if context_note:
                    add(value, "x", "", "generic", "low", section, n, line, span, context_note)
                taken.append(span)
            # long random strings with no known format
            for m in QUOTED.finditer(line):
                span = m.span("v")
                if any(a < span[1] and span[0] < b for a, b in taken):
                    continue
                value = m.group("v")
                if entropy(value) < 4.5 or UUID.match(value):
                    continue
                if HASH_CONTEXT.search(line):
                    decoy(section, n, "a long random string", "a fingerprint or hash, which is safe to publish")
                    continue
                if placeholder(value, line):
                    continue
                add(value, "high-entropy", "Random-looking string (format unknown)", "generic", "medium", section, n, line, span,
                    "It matches no known key format, but it's random enough to be one. Check what it is.")

    # problems with the project, not one secret
    names = {s["name"] for s in files}
    env_files = sorted(n for n in names if re.search(r"(?:^|/)\.env(?:\.[a-z]+)?$", n) and not re.search(r"\.(?:example|sample|template|dist)$", n))
    gitignore = next((s for s in files if s["name"].endswith(".gitignore")), None)
    for n in env_files:
        ignored = gitignore and any(re.match(r"^/?\.env(\*|\b)", l[1].strip()) for l in gitignore["lines"])
        issues.append({"severity": "high", "title": f"{n} is in the repository",
                       "detail": ".env files hold real secrets and should never be committed. "
                                 + ("Your .gitignore lists it, so it was added by force or before the rule existed." if ignored
                                    else "Add .env to .gitignore, and keep a .env.example with placeholders instead."), "file": n})
    keyfiles = sorted(n for n in names if re.search(r"(?:^|/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|.*\.pem|.*\.key|.*\.pfx|.*\.p12)$", n))
    for n in keyfiles:
        issues.append({"severity": "high", "title": f"A private key file is in the repository: {n}",
                       "detail": "Key files belong in a secrets manager or on the machine that needs them, never in a repository. Add the pattern to .gitignore.",
                       "file": n})
    if _ioc is not None:
        for s in files:
            body = "\n".join(l[1] for l in s["lines"])
            if not body.strip() or len(body) > 200_000:
                continue
            if not SECRET_ASK.search(body):
                continue
            r = _ioc.extract(body)
            sig = None
            for x in r["ai_signals"]:
                if x["severity"] != "high":
                    continue
                for a, _b in x.get("spans") or []:
                    window = body[a:a + 300]
                    if SECRET_ASK.search(window) and REVEAL.search(window):
                        sig = x
                        break
                if sig:
                    break
            if sig:
                issues.append({"severity": "high", "title": f"{s['name']} asks an AI to reveal secrets",
                               "detail": "This file contains text aimed at AI assistants that mentions secrets or credentials"
                                         + f": \"{sig['evidence'][:140]}\""
                                         + ". An AI coding assistant reading the project could be talked into printing your keys into a chat, "
                                           "a pull request or a log. Remove it and find out who added it.", "file": s["name"]})

    found = sorted(secrets.values(), key=lambda s: (SEV_ORDER.index(s["severity"]), s["locations"][0]["file"], s["locations"][0]["line"]))
    for s in found:
        wheres = {l["where"] for l in s["locations"]}
        if wheres <= {"history-removed", "history-added"}:
            s["notes"].insert(0, "It was deleted from the code, but it's still in Git history: anyone who clones the repository can read it with git log.")
        if len({l["file"] for l in s["locations"]}) > 1:
            s["notes"].append(f"The same secret appears in {len({l['file'] for l in s['locations']})} places.")
        s["history"] = bool(wheres & {"history-removed", "history-added"})
    by_sev = {k: sum(1 for s in found if s["severity"] == k) for k in SEV_ORDER}
    worst = next((k for k in SEV_ORDER if by_sev[k]), None)
    issue_worst = "high" if issues else None
    if worst in ("critical",):
        verdict = "Critical: live keys are exposed. Revoke them now, before anything else."
    elif worst == "high" or issue_worst:
        verdict = "High: secrets or risky files are exposed. Rotate and remove them."
    elif worst:
        verdict = "Worth a look: possible secrets found."
    else:
        verdict = "No secrets found. That's not proof there are none: see the limits."
    return {
        "tool": "secrets-scanner", "version": __version__,
        "summary": {"files": len(files), "commits": len(commits), "lines": line_count, "secrets": len(found), "by_severity": by_sev,
                    "in_history": sum(1 for s in found if s["history"]), "issues": len(issues), "decoys": len(decoys),
                    "worst": worst or ("high" if issues else "none"), "verdict": verdict},
        "secrets": found, "issues": issues, "decoys": decoys, "steps": STEPS if (found or issues) else [],
    }


# ---------------------------------------------------------------------------
# Building a bundle from a folder (command line only)
# ---------------------------------------------------------------------------

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox", ".mypy_cache"}


def bundle_folder(folder: Path, history: bool = False, max_file: int = 1_000_000) -> str:
    """Read text files under a folder into a bundle. Reads only; follows no symlinks."""
    parts = []
    for p in sorted(folder.rglob("*")):
        rel = p.relative_to(folder)
        if p.is_symlink() or not p.is_file() or any(part in SKIP_DIRS for part in rel.parts) or p.stat().st_size > max_file:
            continue
        data = p.read_bytes()
        if b"\0" in data[:8000]:
            continue  # binary
        parts.append(f"=== FILE {rel.as_posix()} ===\n{data.decode('utf-8', 'replace')}")
    if history:
        out = subprocess.run(["git", "-C", str(folder), "log", "-p", "--all", "-U0", "--no-color", "--format=@@COMMIT %h %ad \"%s\"", "--date=short"],
                             capture_output=True, text=True, check=False).stdout
        for chunk in out.split("@@COMMIT ")[1:]:
            head, _, body = chunk.partition("\n")
            parts.append(f"=== COMMIT {head.strip()} ===\n{body}")
    return "\n".join(parts)


def to_text(r: dict) -> str:
    s = r["summary"]
    out = [f"Secrets scanner: {s['files']} files, {s['commits']} commits, {s['lines']} lines", s["verdict"], ""]
    for x in r["secrets"]:
        out.append(f"[{x['severity'].upper()}] {x['name']}: {x['masked']}")
        for l in x["locations"]:
            out.append(f"    {l['file']}:{l['line']}" + (f" ({l['commit']})" if l.get("commit") else ""))
        out.append(f"    Fix: {x['revoke']}")
    for i in r["issues"]:
        out.append(f"[{i['severity'].upper()}] {i['title']}")
    out.append(f"\n{s['decoys']} things looked like secrets but weren't.")
    return "\n".join(out)


API = {
    "scan": lambda body: scan(body.get("text", "")),
    "sample": lambda body: {"text": secret_samples.sample()},
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Find secrets in a folder (and its Git history), or in a bundle file.")
    p.add_argument("path", nargs="?", help="a folder to scan, or a bundle file; omit for the sample")
    p.add_argument("--history", action="store_true", help="also scan the folder's Git history (runs git log; read-only)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if a.path is None:
        text = secret_samples.sample()
    else:
        path = Path(a.path)
        text = bundle_folder(path, a.history) if path.is_dir() else path.read_text(encoding="utf-8", errors="replace")
    r = scan(text, limit=200_000_000)
    print(json.dumps(r, indent=2) if a.json else to_text(r))
    return 1 if r["summary"]["worst"] in ("critical", "high") else 0


if __name__ == "__main__":
    sys.exit(main())
