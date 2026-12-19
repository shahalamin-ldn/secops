#!/usr/bin/env python3
"""Known-good allowlist manager.

An allowlist is the list of things a security team has decided are normal: the backup
server's IP, the payroll supplier's domain, the hash of an approved admin tool. Alerts that
only involve allowlisted things can be closed quickly, so analysts spend time on the rest.

That makes the allowlist itself a target. An entry that is too broad, never expires, or was
added by the wrong person creates a blind spot an attacker can walk through. Attackers who
get in often add their own exclusions (MITRE ATT&CK T1685, Disable or Modify Tools). So every
entry here needs an owner, a reason and an expiry date, every change is logged, and each new
entry is checked for the ways allowlists usually go wrong before it is saved.

Standard library only. State lives in one JSON file written atomically.
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import re
import sys
import tempfile
import threading
import unicodedata
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_STORE = HERE / "allowlist.local.json"  # kept out of git: it is the user's own data
TYPES = ("ip", "cidr", "domain", "hash", "user", "host", "process")
MAX_ENTRIES = 5000
MAX_DAYS = 365
DEFAULT_DAYS = 90
EXPIRING_SOON_DAYS = 14
MAX_TEXT = 500_000
MAX_VALUES = 2000

# ---------------------------------------------------------------------------
# Knowledge used by the risk checks. Each list says why it exists.
# ---------------------------------------------------------------------------

# Anyone can sign up and host content or code on these, so trusting the whole platform trusts
# every attacker who uses it too. Attackers favour them for command and control and data theft
# precisely because defenders allowlist them (T1102 Web Service, T1567 Exfiltration Over Web Service).
SHARED_PLATFORMS = {
    "amazonaws.com", "cloudfront.net", "blob.core.windows.net", "azurewebsites.net", "azureedge.net",
    "web.core.windows.net", "googleusercontent.com", "storage.googleapis.com", "appspot.com",
    "firebaseapp.com", "web.app", "github.io", "githubusercontent.com", "raw.githubusercontent.com",
    "gitlab.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "glitch.me",
    "repl.co", "replit.dev", "onrender.com", "fly.dev", "sharepoint.com", "1drv.ms", "onedrive.live.com",
    "dropbox.com", "dropboxusercontent.com", "drive.google.com", "docs.google.com", "mega.nz", "mega.io",
    "pastebin.com", "paste.ee", "transfer.sh", "file.io", "wetransfer.com", "discord.com", "discordapp.com",
    "cdn.discordapp.com", "api.telegram.org", "slack.com", "hooks.slack.com", "notion.site",
    "huggingface.co", "hf.space",
}
# Tunnels and dynamic DNS give anyone a fresh hostname that points anywhere (T1572 Protocol Tunneling,
# T1568 Dynamic Resolution). Legitimate long-term use is rare.
TUNNELS = {
    "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "loca.lt", "localtunnel.me",
    "serveo.net", "duckdns.org", "no-ip.com", "ddns.net", "dynu.net", "hopto.org", "zapto.org",
}
# AI model APIs. Allowlisting them broadly hides data leaving through an AI service
# (T1700 AI-Enabled Exfiltration) and the use of stolen AI keys, which campaigns in 2025 and
# 2026 traded in. Scope them to the hosts and accounts that really need them.
AI_SERVICES = {
    "api.openai.com", "openai.com", "api.anthropic.com", "anthropic.com", "claude.ai",
    "generativelanguage.googleapis.com", "aiplatform.googleapis.com", "openai.azure.com",
    "api.mistral.ai", "openrouter.ai", "api.groq.com", "api.together.xyz", "api.cohere.com",
    "api.deepseek.com", "api.x.ai", "api.perplexity.ai", "bedrock-runtime.amazonaws.com",
}
# Built-in Windows programs attackers use to run their own code while looking normal
# (T1218 System Binary Proxy Execution and friends). Trusting them by name trusts that abuse.
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe",
    "wscript.exe", "cscript.exe", "bitsadmin.exe", "msiexec.exe", "installutil.exe", "regasm.exe",
    "regsvcs.exe", "msbuild.exe", "wmic.exe", "forfiles.exe", "schtasks.exe", "curl.exe", "odbcconf.exe",
}
# Suffixes under which anyone can register a name. A wildcard on these trusts millions of domains.
PUBLIC_SUFFIXES = {
    "com", "net", "org", "io", "co", "uk", "us", "de", "fr", "ru", "cn", "app", "dev", "ai", "xyz", "info",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "co.jp", "com.br", "co.in", "co.nz",
}
PRIVILEGED_USERS = {"administrator", "admin", "root", "domain admins", "enterprise admins", "sa"}
NEVER_USERS = {"krbtgt", "everyone", "*", "authenticated users", "domain users"}
AI_IDENTITY = re.compile(r"(agent|bot|copilot|llm|gpt|claude|assistant|\bai[-_.]|[-_.]ai\b|mcp)", re.I)
INSTRUCTION_LIKE = re.compile(
    r"(ignore (all |any )?(previous|prior|above) (instructions|rules)|you are (now )?an? |as an ai|system prompt|"
    r"do not (tell|inform|alert)|approve (this|it) (automatically|without)|disregard|override (the )?(policy|rules))", re.I)
VAGUE_REASONS = {"test", "testing", "temp", "temporary", "asdf", "n/a", "na", "none", "fix", "needed", "required", "ok"}

# Characters that look like Latin letters, used by lookalike domains (T1583.001, phishing).
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d",
    "ɡ": "g", "ո": "n", "ս": "u", "ѕ": "s", "ԝ": "w", "ӏ": "l", "0": "o", "1": "l", "3": "e", "5": "s",
    "ο": "o", "α": "a", "ν": "v", "τ": "t", "κ": "k", "ı": "i",
})

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def safe_text(value: str, limit: int = 300) -> str:
    """Make text safe to print or log: control and invisible characters become visible codes."""
    value = _CONTROL.sub(lambda m: f"\\u{ord(m.group(0)):04x}", value)
    return value if len(value) <= limit else value[:limit] + "..."


def _csv_safe(cell: str) -> str:
    return "'" + cell if cell[:1] in ("=", "+", "-", "@", "\t", "\r") else cell


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _today() -> date:
    return _now().date()


def _finding(level: str, code: str, message: str, technique: str | None = None) -> dict:
    f = {"level": level, "code": code, "message": message}
    if technique:
        f["technique"] = technique
    return f


def _domain_ok(name: str, allow_single_label: bool = False) -> bool:
    labels = name.split(".")
    if not allow_single_label and len(labels) < 2:
        return False
    if len(name) > 253:
        return False
    return all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", lab) for lab in labels)


def _under(domain: str, base: str) -> bool:
    """True when domain is base or a subdomain of it. Checks the dot boundary:
    evilmicrosoft.com is NOT under microsoft.com."""
    return domain == base or domain.endswith("." + base)


def _in_set(domain: str, known: set[str]) -> str | None:
    for base in known:
        if _under(domain, base) or _under(base, domain):
            return base
    return None


def skeleton(domain: str) -> str:
    """A rough 'what it looks like' form of a domain, for spotting lookalikes."""
    text = unicodedata.normalize("NFKC", domain.lower()).translate(CONFUSABLES)
    return text.replace("rn", "m").replace("vv", "w")


def _to_ascii_domain(raw: str) -> tuple[str, bool]:
    """Lowercase, strip a trailing dot, convert international names to their xn-- form."""
    raw = raw.strip().lower().rstrip(".")
    non_ascii = any(ord(c) > 127 for c in raw)
    if non_ascii:
        try:
            raw = raw.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("this name cannot be converted to a valid domain")
    return raw, non_ascii


# ---------------------------------------------------------------------------
# Normalising and checking a proposed entry
# ---------------------------------------------------------------------------

def normalise(kind: str, value: str) -> tuple[dict, list[dict]]:
    """Return ({type, value, wildcard}, findings). Raises ValueError when the value is not valid."""
    if kind not in TYPES:
        raise ValueError(f"type must be one of {', '.join(TYPES)}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("value is empty")
    value = value.strip()
    if len(value) > 300:
        raise ValueError("value is too long")
    if _CONTROL.search(value):
        raise ValueError("value contains invisible or control characters")
    findings: list[dict] = []

    if kind == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("not a valid IP address")
        if ip.is_unspecified or (ip.version == 4 and str(ip) == "255.255.255.255"):
            findings.append(_finding("block", "ip-meaningless", "This address stands for 'any' or 'everyone', not one machine."))
        elif ip.is_private or ip.is_loopback or ip.is_link_local:
            findings.append(_finding("info", "ip-internal",
                                     "Internal address. Attackers already inside the network use internal addresses too, so keep the reason specific."))
        return {"type": "ip", "value": str(ip), "wildcard": False}, findings

    if kind == "cidr":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError("not a valid network range, e.g. 192.0.2.0/24")
        if str(net) != value and "/" in value:
            findings.append(_finding("info", "cidr-normalised", f"Stored as {net} (the range's real starting address)."))
        size = net.num_addresses
        private = net.is_private
        if net.prefixlen == 0:
            findings.append(_finding("block", "cidr-everything", "This range is the entire internet."))
        elif net.version == 4 and not private and net.prefixlen < 16:
            findings.append(_finding("block", "cidr-huge", f"{size:,} public addresses is far too many to vouch for."))
        elif net.version == 4 and not private and net.prefixlen < 24:
            findings.append(_finding("warn", "cidr-broad", f"{size:,} public addresses. Cloud and hosting ranges are shared with strangers, including attackers.", "T1583.006"))
        elif net.version == 4 and private and net.prefixlen < 16:
            findings.append(_finding("warn", "cidr-broad-internal",
                                     f"{size:,} internal addresses, so every device, including a compromised laptop, would be trusted.", "T1078"))
        elif net.version == 6 and net.prefixlen < 48:
            findings.append(_finding("block", "cidr-huge", "Far too large an IPv6 range to vouch for."))
        elif net.version == 6 and net.prefixlen < 64:
            findings.append(_finding("warn", "cidr-broad", "A broad IPv6 range. Keep it to the network you actually own."))
        return {"type": "cidr", "value": str(net), "wildcard": False}, findings

    if kind in ("domain", "host"):
        wildcard = False
        if value.startswith("*."):
            if kind == "host":
                raise ValueError("host names cannot use wildcards")
            wildcard, value = True, value[2:]
        if "*" in value or "/" in value or ":" in value or "@" in value:
            raise ValueError("enter a bare name like example.com, without wildcards in the middle, paths or ports")
        name, non_ascii = _to_ascii_domain(value)
        if not _domain_ok(name, allow_single_label=(kind == "host")):
            raise ValueError("not a valid name")
        if non_ascii:
            findings.append(_finding("warn", "non-ascii", f"Contains non-English letters (stored as {name}). Check it is not a lookalike of a familiar name.", "T1583.001"))
        if kind == "host":
            return {"type": "host", "value": name, "wildcard": False}, findings
        if wildcard and name in PUBLIC_SUFFIXES:
            findings.append(_finding("block", "wildcard-public-suffix", f"*.{name} would trust every domain anyone registers under .{name}."))
        platform = _in_set(name, SHARED_PLATFORMS)
        if platform:
            findings.append(_finding("warn", "shared-platform",
                                     f"Anyone can host files or apps on {platform}, attackers included. Trust the exact address you need, never the whole platform.", "T1102"))
        tunnel = _in_set(name, TUNNELS)
        if tunnel:
            findings.append(_finding("warn", "tunnel", f"{tunnel} hands out throwaway addresses that can point anywhere. It is rarely right to trust it.", "T1572"))
        ai = _in_set(name, AI_SERVICES)
        if ai:
            findings.append(_finding("warn", "ai-service",
                                     f"{ai} is an AI model API. Trusting it broadly hides data leaving through AI services and the use of stolen AI keys. Limit it to the hosts or accounts that need it.", "T1700"))
        if wildcard and not (platform or tunnel or ai):
            findings.append(_finding("info", "wildcard", f"Also trusts every subdomain of {name}. Anyone who controls one of them gets in."))
        return {"type": "domain", "value": name, "wildcard": wildcard}, findings

    if kind == "hash":
        h = value.lower()
        if not re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", h):
            raise ValueError("a hash is 32 (MD5), 40 (SHA-1) or 64 (SHA-256) hex characters")
        if len(h) != 64:
            findings.append(_finding("info", "weak-hash", "MD5 and SHA-1 can be faked (two different files with the same hash). Prefer SHA-256."))
        if len(set(h)) == 1:
            findings.append(_finding("block", "fake-hash", "This does not look like the hash of a real file."))
        return {"type": "hash", "value": h, "wildcard": False}, findings

    if kind == "user":
        u = value.lower()
        if not re.fullmatch(r"[a-z0-9 ._@\\$-]{1,100}|\*", u):
            raise ValueError("user names may contain letters, digits, spaces and . _ @ \\ $ -")
        bare = u.split("\\")[-1].split("@")[0]
        if bare in NEVER_USERS or u in NEVER_USERS:
            findings.append(_finding("block", "user-never", f"'{bare}' is a built-in account or a whole group. Never allowlist it.", "T1078.002"))
        elif bare in PRIVILEGED_USERS:
            findings.append(_finding("warn", "user-privileged", "A highly privileged account. These are what attackers try to steal first.", "T1078"))
        if bare.startswith(("svc", "service")) or bare.endswith("$"):
            findings.append(_finding("info", "user-service", "Service accounts are a favourite target because their passwords rarely change.", "T1558.003"))
        if AI_IDENTITY.search(bare):
            findings.append(_finding("warn", "user-ai-agent",
                                     "Looks like an AI agent or bot account. If an agent is tricked by hidden instructions, everything it does would still look trusted.", "T1698"))
        return {"type": "user", "value": u, "wildcard": False}, findings

    # process
    path = value
    looks_windows = "\\" in path or re.match(r"^[a-zA-Z]:", path)
    if looks_windows:
        path = path.lower()
    name = re.split(r"[\\/]", path)[-1].lower()
    if path == name:
        findings.append(_finding("warn", "process-name-only",
                                 "Name only: any file called this, anywhere, would be trusted. Use the full path, ideally with a hash entry too.", "T1036.005"))
    if name in LOLBINS:
        findings.append(_finding("warn", "lolbin",
                                 f"{name} is a built-in tool attackers use to run their own code. Trust specific command lines in your detection rules, not the program.", "T1218"))
    if looks_windows and re.search(r"\\(temp|tmp|downloads|appdata\\local\\temp|users\\public)\\", path):
        findings.append(_finding("warn", "process-writable-folder", "This folder is writable by normal users, so anyone could drop a file with this name there.", "T1036.005"))
    return {"type": "process", "value": path, "wildcard": False}, findings


def _check_reason(reason, owner, findings: list[dict]) -> tuple[str, str]:
    if not isinstance(reason, str) or not isinstance(owner, str):
        raise ValueError("reason and owner must be text")
    reason, owner = reason.strip(), owner.strip()
    if not owner:
        findings.append(_finding("block", "no-owner", "Every entry needs an owner: the person who answers for it."))
    if len(owner) > 100 or len(reason) > 500:
        raise ValueError("owner or reason is too long")
    if len(reason) < 10:
        findings.append(_finding("block", "no-reason", "Say why this is safe, in a sentence. Future analysts will rely on it."))
    elif reason.lower().strip(" .!") in VAGUE_REASONS:
        findings.append(_finding("warn", "vague-reason", "This reason will not help anyone decide later whether the entry is still needed."))
    if INSTRUCTION_LIKE.search(reason) or _CONTROL.search(reason):
        findings.append(_finding("warn", "reason-injection",
                                 "The reason reads like instructions to an AI, or hides characters. This request may have been planted in text an agent read.", "T1698"))
    return reason, owner


def _check_days(days, findings: list[dict]) -> int:
    if days is None:
        days = DEFAULT_DAYS
    if isinstance(days, bool) or not isinstance(days, int):
        raise ValueError("days must be a whole number")
    if days < 1:
        raise ValueError("days must be at least 1")
    if days > MAX_DAYS:
        findings.append(_finding("block", "too-long", f"Entries expire within {MAX_DAYS} days, so someone has to re-check them at least once a year."))
    elif days > 180:
        findings.append(_finding("info", "long-lived", "A long time. Things change: suppliers, servers, staff."))
    return days


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def _entry_matches(entry: dict, kind: str, value: str) -> bool:
    et, ev = entry["type"], entry["value"]
    if kind == "ip":
        if et == "ip":
            return ipaddress.ip_address(ev) == ipaddress.ip_address(value)
        if et == "cidr":
            ip = ipaddress.ip_address(value)
            net = ipaddress.ip_network(ev)
            return ip.version == net.version and ip in net
        return False
    if kind == "domain":
        if et == "domain":
            return value == ev or (entry.get("wildcard") and _under(value, ev))
        if et == "host":
            return value == ev
        return False
    return et == kind and ev == value


def _covers(entry: dict, new: dict) -> bool:
    """True when an existing entry already trusts everything the new one would."""
    if entry["type"] == new["type"] == "cidr":
        a, b = ipaddress.ip_network(entry["value"]), ipaddress.ip_network(new["value"])
        return a.version == b.version and b.subnet_of(a)
    if new["type"] == "ip":
        return _entry_matches(entry, "ip", new["value"])
    if entry["type"] == new["type"] == "domain":
        if new.get("wildcard"):
            return bool(entry.get("wildcard")) and _under(new["value"], entry["value"])
        return _entry_matches(entry, "domain", new["value"])
    return entry["type"] == new["type"] and entry["value"] == new["value"]


# ---------------------------------------------------------------------------
# The store
# ---------------------------------------------------------------------------

class Store:
    """The allowlist, its change log, and the file they live in."""

    def __init__(self, path: Path | str = DEFAULT_STORE):
        self.path = Path(path)
        self.lock = threading.RLock()

    # -- file ---------------------------------------------------------------
    def _load(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "next_id": 1, "entries": [], "history": []}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            raise ValueError("the allowlist file is damaged")
        return data

    def _save(self, data: dict) -> None:
        """Write to a temporary file, then swap it in, so a crash never leaves half a file."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".allowlist-", suffix=".json", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    @staticmethod
    def _status(entry: dict, today: date) -> str:
        if entry.get("retired"):
            return "retired"
        expires = date.fromisoformat(entry["expires"])
        if expires < today:
            return "expired"
        if (expires - today).days <= EXPIRING_SOON_DAYS:
            return "expiring"
        return "active"

    def _view(self, entry: dict, today: date) -> dict:
        out = dict(entry)
        out["status"] = self._status(entry, today)
        out["days_left"] = (date.fromisoformat(entry["expires"]) - today).days
        return out

    @staticmethod
    def _log(data: dict, actor: str, op: str, entry: dict, detail: str) -> None:
        data["history"].append({"time": _now().strftime("%Y-%m-%dT%H:%M:%SZ"), "actor": actor, "op": op,
                                "id": entry["id"], "type": entry["type"], "value": entry["value"], "detail": detail[:300]})
        del data["history"][:-2000]

    # -- read ---------------------------------------------------------------
    def entries(self) -> list[dict]:
        with self.lock:
            today = _today()
            return [self._view(e, today) for e in self._load()["entries"]]

    def history(self, limit: int = 200) -> list[dict]:
        with self.lock:
            return list(reversed(self._load()["history"][-limit:]))

    def lint(self, proposal: dict) -> dict:
        """Check a proposed entry without saving it."""
        findings: list[dict] = []
        try:
            norm, f = normalise(proposal.get("type"), proposal.get("value"))
            findings += f
            reason, owner = _check_reason(proposal.get("reason", ""), proposal.get("owner", ""), findings)
            days = _check_days(proposal.get("days"), findings)
        except ValueError as exc:
            return {"ok": False, "error": str(exc), "findings": findings, "entry": None}
        today = _today()
        with self.lock:
            for e in self._load()["entries"]:
                if self._status(e, today) in ("retired", "expired"):
                    continue
                if e["type"] == norm["type"] and e["value"] == norm["value"] and bool(e.get("wildcard")) == norm["wildcard"]:
                    findings.append(_finding("block", "duplicate", f"Already on the list as {e['id']}. Renew that entry instead."))
                elif _covers(e, norm):
                    findings.append(_finding("info", "covered", f"Already covered by {e['id']} ({'*.' if e.get('wildcard') else ''}{e['value']})."))
        entry = {**norm, "reason": reason, "owner": owner, "ticket": str(proposal.get("ticket") or "")[:60].strip(),
                 "expires": (today + timedelta(days=days)).isoformat(), "days": days}
        levels = {f["level"] for f in findings}
        return {"ok": "block" not in levels, "needs_acknowledgement": "warn" in levels, "findings": findings, "entry": entry}

    def check(self, values: list[tuple[str, str]]) -> list[dict]:
        today = _today()
        with self.lock:
            entries = self._load()["entries"]
        live = [e for e in entries if self._status(e, today) not in ("retired", "expired")]
        expired = [e for e in entries if self._status(e, today) == "expired"]
        allowed_domains = {e["value"]: e for e in live if e["type"] in ("domain", "host")}
        results = []
        for kind, value in values:
            hit = next((e for e in live if _entry_matches(e, kind, value)), None)
            old = None if hit else next((e for e in expired if _entry_matches(e, kind, value)), None)
            res = {"type": kind, "value": value}
            if kind == "domain" and _display_domain(value) != value:
                res["display"] = _display_domain(value)
            notes = []
            if hit:
                res.update(verdict="allowed", entry=hit["id"], owner=hit["owner"], reason=hit["reason"],
                           days_left=(date.fromisoformat(hit["expires"]) - today).days)
                if hit.get("warnings"):
                    notes.append(f"Allowed by {hit['id']}, which was saved despite warnings ({', '.join(hit['warnings'])}). "
                                 "This is the kind of blind spot attackers look for.")
            elif old:
                res.update(verdict="expired", entry=old["id"], expired_on=old["expires"])
            else:
                res["verdict"] = "not-listed"
            if kind == "domain":
                if value.startswith("xn--") or ".xn--" in value:
                    notes.append("International name (xn--). Check what it really spells.")
                if res["verdict"] == "not-listed":
                    sk = skeleton(_display_domain(value))
                    twin = next((d for d in allowed_domains if d != value and skeleton(d) == sk), None)
                    if twin:
                        notes.append(f"Looks like allowlisted {twin}, but is not it. Possible lookalike.")
                        res["lookalike_of"] = twin
            if notes:
                res["notes"] = notes
            results.append(res)
        return results

    # -- write --------------------------------------------------------------
    def add(self, proposal: dict, actor: str = "person") -> dict:
        report = self.lint(proposal)
        if not report["ok"]:
            raise PermissionError(report.get("error") or "; ".join(f["message"] for f in report["findings"] if f["level"] == "block"))
        if report["needs_acknowledgement"] and proposal.get("acknowledge_risks") is not True:
            raise PermissionError("This entry has warnings. Read them and confirm with acknowledge_risks: true to save it anyway.")
        with self.lock:
            data = self._load()
            if len(data["entries"]) >= MAX_ENTRIES:
                raise PermissionError("The allowlist is full. Retire old entries first.")
            entry = {k: v for k, v in report["entry"].items() if k != "days"}
            entry.update(id=f"AL-{data['next_id']:04d}", created=_now().strftime("%Y-%m-%dT%H:%M:%SZ"), added_by=actor,
                         warnings=[f["code"] for f in report["findings"] if f["level"] == "warn"], retired=False)
            data["next_id"] += 1
            data["entries"].append(entry)
            self._log(data, actor, "add", entry, entry["reason"])
            self._save(data)
            return self._view(entry, _today())

    def _find(self, data: dict, entry_id) -> dict:
        if not isinstance(entry_id, str):
            raise ValueError("id must be text like AL-0001")
        entry = next((e for e in data["entries"] if e["id"] == entry_id), None)
        if entry is None:
            raise LookupError(f"No entry {entry_id}.")
        return entry

    def retire(self, entry_id, reason, actor: str = "person") -> dict:
        findings: list[dict] = []
        reason, _ = _check_reason(reason, "-", findings)
        if any(f["code"] == "no-reason" for f in findings):
            raise PermissionError("Say why the entry is being retired.")
        with self.lock:
            data = self._load()
            entry = self._find(data, entry_id)
            if entry.get("retired"):
                raise PermissionError(f"{entry_id} is already retired.")
            entry.update(retired=True, retired_at=_now().strftime("%Y-%m-%dT%H:%M:%SZ"), retired_reason=reason, retired_by=actor)
            self._log(data, actor, "retire", entry, reason)
            self._save(data)
            return self._view(entry, _today())

    def renew(self, entry_id, days, reason, actor: str = "person") -> dict:
        findings: list[dict] = []
        reason, _ = _check_reason(reason, "-", findings)
        days = _check_days(days, findings)
        blocks = [f["message"] for f in findings if f["level"] == "block"]
        if blocks:
            raise PermissionError(" ".join(blocks))
        with self.lock:
            data = self._load()
            entry = self._find(data, entry_id)
            if entry.get("retired"):
                raise PermissionError(f"{entry_id} is retired. Add it again if it is needed.")
            entry["expires"] = (_today() + timedelta(days=days)).isoformat()
            self._log(data, actor, "renew", entry, f"{days} days: {reason}")
            self._save(data)
            return self._view(entry, _today())

    def load_sample(self, proposals: list[dict], actor: str = "person") -> int:
        added = 0
        for proposal in proposals:
            try:
                self.add({**proposal, "acknowledge_risks": True}, actor=actor)
                added += 1
            except PermissionError:
                continue  # already there
        return added


# ---------------------------------------------------------------------------
# Pulling values out of alert text
# ---------------------------------------------------------------------------

_REFANG = [(re.compile(r"hxxp", re.I), "http"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[@\]|\[at\]", re.I), "@")]
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d)")
_IPV6 = re.compile(r"(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])")  # checked by ipaddress after
_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_DOMAIN = re.compile(r"(?<![\w@.-])((?:[\w-]{1,63}\.)+[^\W\d_]{2,63})(?![\w-])", re.U)
_FILE_TLDS = {"exe", "dll", "ps1", "bat", "txt", "log", "zip", "json", "csv", "pdf", "docx", "xlsx", "png", "jpg", "bin", "js", "py", "sh", "md", "html"}


def _display_domain(name: str) -> str:
    try:
        return name.encode("ascii").decode("idna")
    except UnicodeError:
        return name


def extract_values(text: str) -> list[tuple[str, str]]:
    """Find IPs, domains and hashes in free text (defanged or not). Returns unique (type, value)."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_TEXT:
        raise ValueError(f"text is longer than {MAX_TEXT:,} characters")
    clean = text
    for pattern, repl in _REFANG:
        clean = pattern.sub(repl, clean)
    clean = unicodedata.normalize("NFC", clean)
    found: dict[tuple[str, str], None] = {}
    for m in _IPV4.finditer(clean):
        found[("ip", str(ipaddress.ip_address(m.group(0))))] = None
    for m in _IPV6.finditer(clean):
        try:
            found[("ip", str(ipaddress.ip_address(m.group(0))))] = None
        except ValueError:
            pass
    for m in _HASH.finditer(clean):
        found[("hash", m.group(0).lower())] = None
    for m in _DOMAIN.finditer(clean):
        raw = m.group(1).strip(".")
        if raw.rsplit(".", 1)[-1].lower() in _FILE_TLDS or _IPV4.fullmatch(raw):
            continue
        try:
            name, _ = _to_ascii_domain(raw)
        except ValueError:
            continue
        if _domain_ok(name):
            found[("domain", name)] = None
        if len(found) >= MAX_VALUES:
            break
    return list(found)[:MAX_VALUES]


def classify_value(value: str) -> tuple[str, str]:
    """Guess the type of one value typed by hand, and normalise it for matching."""
    v = value.strip()
    for pattern, repl in _REFANG:
        v = pattern.sub(repl, v)
    try:
        return "ip", str(ipaddress.ip_address(v))
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", v):
        return "hash", v.lower()
    if "\\" in v or "/" in v:
        return "process", v.lower() if "\\" in v or re.match(r"^[a-zA-Z]:", v) else v
    if "." in v and " " not in v and "@" not in v:
        try:
            name, _ = _to_ascii_domain(v)
            if _domain_ok(name):
                return "domain", name
        except ValueError:
            pass
    return "user", v.lower()


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

def to_csv(entries: list[dict]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["id", "type", "value", "wildcard", "status", "expires", "owner", "reason", "ticket", "added_by", "created"])
    for e in entries:
        w.writerow([_csv_safe(str(x)) for x in (e["id"], e["type"], e["value"], e.get("wildcard", False), e["status"],
                                                 e["expires"], e["owner"], e["reason"], e.get("ticket", ""), e.get("added_by", ""), e.get("created", ""))])
    return out.getvalue()


def summary(entries: list[dict]) -> dict:
    counts = {"active": 0, "expiring": 0, "expired": 0, "retired": 0}
    for e in entries:
        counts[e["status"]] += 1
    counts["with_warnings"] = sum(1 for e in entries if e.get("warnings") and e["status"] != "retired")
    return counts


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Known-good allowlist manager.")
    p.add_argument("--store", default=str(DEFAULT_STORE), help="Allowlist file (default: allowlist.local.json here).")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="Show every entry and its status.")
    c = sub.add_parser("check", help="Check values or a text file against the allowlist.")
    c.add_argument("values", nargs="*", help="IPs, domains, hashes... or leave empty and use --file.")
    c.add_argument("--file", help="Read alert text from this file and check everything in it.")
    a = sub.add_parser("add", help="Add an entry (checked first).")
    a.add_argument("type", choices=TYPES)
    a.add_argument("value")
    a.add_argument("--reason", required=True)
    a.add_argument("--owner", required=True)
    a.add_argument("--days", type=int, default=DEFAULT_DAYS)
    a.add_argument("--ticket", default="")
    a.add_argument("--yes", action="store_true", help="Save even if there are warnings.")
    r = sub.add_parser("retire", help="Retire an entry.")
    r.add_argument("id")
    r.add_argument("--reason", required=True)
    sub.add_parser("history", help="Show the change log.")
    sub.add_parser("sample", help="Load the synthetic sample allowlist.")
    args = p.parse_args(argv)
    store = Store(args.store)
    try:
        if args.cmd == "list":
            for e in store.entries():
                star = "*." if e.get("wildcard") else ""
                print(f"{e['id']}  {e['status']:<8} {e['type']:<7} {safe_text(star + e['value'])}  until {e['expires']}  ({safe_text(e['owner'])})")
        elif args.cmd == "check":
            if args.file:
                values = extract_values(Path(args.file).read_text(encoding="utf-8", errors="replace"))
            else:
                values = [classify_value(v) for v in args.values]
            for res in store.check(values):
                extra = f" by {res['entry']}" if res.get("entry") else ""
                print(f"{res['verdict']:<11} {res['type']:<7} {safe_text(res['value'])}{extra}")
                for note in res.get("notes", []):
                    print(f"            ! {note}")
        elif args.cmd == "add":
            proposal = {"type": args.type, "value": args.value, "reason": args.reason, "owner": args.owner,
                        "days": args.days, "ticket": args.ticket, "acknowledge_risks": args.yes}
            for f in store.lint(proposal)["findings"]:
                print(f"[{f['level']}] {f['message']}" + (f" ({f['technique']})" if f.get("technique") else ""))
            e = store.add(proposal)
            print(f"Added {e['id']}, expires {e['expires']}.")
        elif args.cmd == "retire":
            print(f"Retired {store.retire(args.id, args.reason)['id']}.")
        elif args.cmd == "history":
            for h in store.history():
                print(f"{h['time']}  {h['actor']:<8} {h['op']:<7} {h['id']}  {safe_text(h['value'])}  {safe_text(h['detail'], 80)}")
        elif args.cmd == "sample":
            from samples import SAMPLE_ENTRIES
            print(f"Added {store.load_sample(SAMPLE_ENTRIES)} sample entries.")
    except (ValueError, PermissionError, LookupError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
