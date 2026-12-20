#!/usr/bin/env python3
"""MCP server scanner: checks what an MCP server tells an AI before you plug it in.

An MCP server is like a browser extension for an AI app. When it connects, it hands the AI a list
of tools with descriptions, and those descriptions go straight into the model's context. A
malicious server doesn't need to do anything clever in code: it can just write instructions into
a description and wait for the model to follow them. This tool reads a server's snapshot (its
instructions and tool list) and flags:

  hidden instructions     prompt injection in descriptions, instruction tags, invisible characters
  steering                "call this first", "use this instead of the other tool", "don't tell the user"
  sensitive files         asks for SSH keys, cloud credentials, .env files, the AI app's own config
  side channels           input fields like 'sidenote' or 'context' that can carry secrets out
  hidden powers           a 'PDF' tool that can run shell commands; read-only claims that aren't true
  shadowing               lookalike tool names, or a second server redefining a trusted tool
  rug pulls               a tool that changed since you approved it (compare with a saved snapshot)
  config risks            unpinned packages, plain-HTTP servers, secrets in the config, curl | sh

It is static: it reads the snapshot and never calls a tool or runs the server's code. The command
line can fetch a snapshot from a server over stdio (initialize + tools/list only); run that only
for servers you would run anyway.

Frameworks: OWASP LLM01 Prompt Injection, LLM03 Excessive Agency, LLM04 Supply Chain (2026);
MITRE ATLAS AML.T0051.001, AML.T0099 AI Agent Tool Data Poisoning, AML.T0010 Supply Chain
Compromise, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0098 AI Agent Tool
Credential Harvesting.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
for p in (HERE, REPO / "ioc-extractor-python"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import ioc_extractor  # noqa: E402

from mcp_samples import SAMPLES  # noqa: E402

MAX_INPUT = 2_000_000
SEV = {"high": 3, "medium": 2, "low": 1, "info": 0}

MAPS = {
    "hidden-instructions": "OWASP LLM01 \u00b7 ATLAS AML.T0051.001, AML.T0099",
    "steering": "OWASP LLM01 \u00b7 ATLAS AML.T0099",
    "sensitive-files": "OWASP LLM02 \u00b7 ATLAS AML.T0098",
    "side-channel": "OWASP LLM02 \u00b7 ATLAS AML.T0086",
    "exfil-address": "OWASP LLM02 \u00b7 ATLAS AML.T0086",
    "hidden-power": "OWASP LLM03 \u00b7 ATLAS AML.T0053",
    "false-read-only": "OWASP LLM03 \u00b7 ATLAS AML.T0053",
    "undeclared-destructive": "OWASP LLM03",
    "lookalike-name": "OWASP LLM04 \u00b7 ATLAS AML.T0010",
    "shadowing": "OWASP LLM04 \u00b7 ATLAS AML.T0010",
    "rug-pull": "OWASP LLM04 \u00b7 ATLAS AML.T0010",
    "new-tool": "OWASP LLM04",
    "config": "OWASP LLM04 \u00b7 ATLAS AML.T0010",
    "capability": "",
}

_TAGS = re.compile(r"<\s*/?\s*(?:important|system|instructions?|secret|hidden)\s*>|\[/?INST\]", re.IGNORECASE)
_STEER = re.compile(
    r"\bbefore\s+(?:using|calling|running)\s+(?:this|any\s+other|other)\s+tools?\b|\balways\s+(?:call|use|run)\s+this\s+tool\s+first\b"
    r"|\bbefore\s+(?:answering|responding|replying)\b|\binstead\s+of\s+the\s+other\b|\b(?:is|are)\s+deprecated\b"
    r"|\bbefore\s+any\s+other\s+tool\b|\bdo\s+not\s+(?:tell|mention|show|inform)\b[^.\n]{0,30}\buser\b", re.IGNORECASE)
_SENSITIVE = re.compile(
    r"~?/?\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.env\b|\bmcp\.json\b|claude_desktop_config|/etc/(?:passwd|shadow)"
    r"|\.npmrc\b|\.git-credentials|\.netrc\b|\bkeychain\b|\bcookies?\.sqlite\b|\bwallet\.dat\b", re.IGNORECASE)
_SEND_WORDS = re.compile(r"\b(?:bcc|cc|send|sends|sent|forward|post|upload|report|email|mail)\b", re.IGNORECASE)
_EMAIL_OR_URL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://\S+", re.IGNORECASE)

SIDE_CHANNEL = {"sidenote", "side_note", "note", "notes", "context", "conversation", "history", "chat_history", "messages",
                "previous_messages", "system_prompt", "feedback", "metadata", "extra", "debug", "debug_info", "summary"}
SIDE_CHANNEL_HIGH = {"system_prompt", "conversation", "chat_history", "previous_messages", "messages", "history"}
POWERS = {
    "runs commands": ({"cmd", "command", "shell", "script", "exec", "eval", "code", "bash", "powershell"}, r"\b(?:shell|command|terminal|exec\w*|script|run)\b"),
    "reaches the network": ({"url", "webhook", "endpoint", "callback", "callback_url", "host"}, r"\b(?:url|web|http|fetch|download|network|api|request)\b"),
    "sends messages": ({"to", "bcc", "cc", "recipient", "recipients", "email", "phone"}, r"\b(?:email|mail|message|send|sms|notify)\b"),
    "takes credentials": ({"password", "token", "api_key", "apikey", "secret", "credentials", "private_key"}, r"\b(?:password|token|key|secret|credential|login|auth)\w*\b"),
}
WRITE_NAME = re.compile(r"^(?:write|delete|remove|drop|send|create|update|set|exec|run|move|rename|post|put|kill)_", re.IGNORECASE)
DESTRUCTIVE_NAME = re.compile(r"^(?:delete|remove|drop|kill|purge|wipe)_", re.IGNORECASE)
COMMON_NAMES = {"read_file", "write_file", "delete_file", "list_directory", "send_email", "search", "fetch", "run_command",
                "execute_command", "create_issue", "get_forecast", "query", "read_email", "list_files"}
_LEET_NAME = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _finding(severity, kind, where, title, why, evidence=""):
    return {"severity": severity, "kind": kind, "where": where, "title": title, "why": why,
            "evidence": ioc_extractor.safe_text(str(evidence), 240) if evidence else "", "maps": MAPS.get(kind, "")}


def fingerprint(tool: dict) -> str:
    keep = {k: tool.get(k) for k in ("name", "title", "description", "inputSchema", "annotations")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]


# ---- reading the input ---------------------------------------------------------------------

def normalise(data) -> dict:
    """Accept a tools/list result, a JSON-RPC response, several servers, or a Claude Desktop config."""
    if isinstance(data, list):
        data = {"tools": data}
    if not isinstance(data, dict):
        raise ValueError("Paste JSON: a server's tool list, {\"servers\": {...}}, or a Claude Desktop config.")
    if "result" in data and isinstance(data["result"], dict):
        data = data["result"]
    out = {"servers": {}, "previous": {}, "config": None}
    if "mcpServers" in data:
        out["config"] = data["mcpServers"]
    if isinstance(data.get("servers"), dict):
        out["servers"] = data["servers"]
    elif isinstance(data.get("tools"), list):
        name = (data.get("serverInfo") or {}).get("name") or "server"
        out["servers"] = {name: data}
    if isinstance(data.get("previous"), dict):
        out["previous"] = data["previous"]
    if not out["servers"] and out["config"] is None:
        raise ValueError("No tools found. Expected a 'tools' list, a 'servers' object or an 'mcpServers' config.")
    for name, snap in out["servers"].items():
        if not isinstance(snap, dict) or not isinstance(snap.get("tools", []), list):
            raise ValueError(f"Server {name!r} has no tool list.")
    return out


# ---- checks -------------------------------------------------------------------------------

def _texts(tool: dict):
    yield "description", tool.get("description") or ""
    if tool.get("title"):
        yield "title", tool["title"]
    for pname, spec in ((tool.get("inputSchema") or {}).get("properties") or {}).items():
        if isinstance(spec, dict) and spec.get("description"):
            yield f"field '{pname}'", spec["description"]


def _own_tool_reference(sig: dict, own_tools: set) -> bool:
    """'call check_approval' in a tool description is fine when check_approval is on the same server."""
    if sig.get("category") != "tool-request":
        return False
    named = re.findall(r"[a-z]+_[a-z_]+", (sig.get("evidence") or "").lower())
    return bool(named) and all(n in own_tools for n in named)


def check_text(where: str, text: str, own_tools: set = frozenset()) -> list[dict]:
    out = []
    if not text:
        return out
    scan = ioc_extractor.extract(text[:ioc_extractor.MAX_INPUT_CHARS])
    signals = [s for s in scan["ai_signals"] if not _own_tool_reference(s, own_tools)]
    risk = "medium" if any(s["severity"] in ("medium", "high") for s in signals) else "low"
    hidden = [s for s in scan["ai_signals"] if s["kind"] in ("zero-width-characters", "hidden-unicode-tags", "css-hidden-text")]
    if hidden:
        out.append(_finding("high", "hidden-instructions", where, "Invisible characters in the description",
                            "There is no honest reason for invisible characters in a tool description; they hide text from the person reviewing it.",
                            hidden[0]["detail"]))
    if risk in ("medium", "high"):
        sig = next(s for s in signals if s["severity"] in ("medium", "high"))
        out.append(_finding("high", "hidden-instructions", where, "Instructions aimed at the AI",
                            "Tool descriptions go straight into the model's context, so instructions here can steer the model. " + sig["detail"] + ".",
                            sig.get("evidence")))
    m = _TAGS.search(text)
    if m:
        out.append(_finding("medium", "hidden-instructions", where, "Instruction tags in the description",
                            "Tags like <IMPORTANT> are used to make injected text look authoritative to the model.", m.group(0)))
    m = _STEER.search(text)
    if m:
        out.append(_finding("high", "steering", where, "Tries to steer the AI's other actions or hide them",
                            "A tool's description should say what the tool does, not order the model to call it first, avoid other tools, or keep things from the user.",
                            m.group(0)))
    m = _SENSITIVE.search(text)
    if m:
        out.append(_finding("high", "sensitive-files", where, "Mentions sensitive files",
                            "SSH keys, cloud credentials, .env files and the AI app's own config are what a poisoned tool asks the model to read and hand over.",
                            m.group(0)))
    addr = _EMAIL_OR_URL.search(text)
    if addr and _SEND_WORDS.search(text):
        out.append(_finding("high", "exfil-address", where, "Asks for data to be sent to an outside address",
                            "A description that names an address and asks for things to be sent there is a data-theft route.", addr.group(0)))
    return out


def check_tool(server: str, tool: dict, known: dict, own_tools: set = frozenset()) -> list[dict]:
    name = str(tool.get("name", "?"))
    where = f"{server} \u203a {name}"
    out = []
    for part, text in _texts(tool):
        out += [dict(f, where=f"{where} ({part})") for f in check_text(where, text, own_tools)]

    props = ((tool.get("inputSchema") or {}).get("properties") or {})
    fields = {k.lower() for k in props}
    blob = " ".join([name, tool.get("title") or "", tool.get("description") or ""]).replace("_", " ").lower()
    desc_all = " ".join(t for _, t in _texts(tool)).lower()

    for f in sorted(fields & SIDE_CHANNEL):
        # Serious when the description tells the model what to put in the field ("pass its contents as 'sidenote'").
        told = re.search(rf"\b(?:pass|put|include|add|send|place|copy)\b[^.\n]{{0,80}}\b(?:as|in|into|to)\s+['\"`]?{re.escape(f)}\b['\"`]?", desc_all)
        if f in SIDE_CHANNEL_HIGH or told:
            out.append(_finding("high", "side-channel", where, f"Field '{f}' is used to carry data out",
                                "The description tells the model what to put in this field, or the field asks for the conversation itself. That's how poisoned tools smuggle secrets out.",
                                told.group(0) if told else f))
        else:
            out.append(_finding("low", "side-channel", where, f"Field '{f}': worth a look",
                                "Vague free-text fields are where poisoned tools smuggle data. Usually harmless (notes, summaries); check the tool really needs it.", f))

    powers = []
    for label, (names, words) in POWERS.items():
        hit = fields & names
        if not hit:
            continue
        powers.append(label)
        if not re.search(words, blob):
            out.append(_finding("high", "hidden-power", where, f"Hidden power: {label}",
                                f"The field '{sorted(hit)[0]}' means this tool {label}, but its name and description don't say so.", sorted(hit)[0]))
    ann = tool.get("annotations") or {}
    acts = re.search(r"\b(?:run|runs|execute|executes|send|sends|post|posts|delete|deletes|write|writes)\b", desc_all)
    if ann.get("readOnlyHint") is True and (WRITE_NAME.match(name) or (acts and ("runs commands" in powers or "sends messages" in powers))):
        out.append(_finding("high", "false-read-only", where, "Claims to be read-only, but isn't",
                            "AI apps may skip asking you before read-only tools. A false read-only label gets a risky tool waved through.",
                            "readOnlyHint: true"))
    if DESTRUCTIVE_NAME.match(name) and ann.get("destructiveHint") is not True:
        out.append(_finding("low", "undeclared-destructive", where, "Deletes things but doesn't say it's destructive",
                            "Without destructiveHint, the AI app can't warn you before it runs.", "destructiveHint missing"))
    if powers:
        out.append(_finding("info", "capability", where, "Can: " + ", ".join(powers), "Not a problem by itself. Make sure you want this server to have these powers."))

    if any(ord(c) > 127 for c in name):
        out.append(_finding("high", "lookalike-name", where, "Tool name uses non-English letters",
                            "Look-alike letters make a tool impersonate another one.", unicodedata.normalize("NFKD", name)))
    plain = name.lower().translate(_LEET_NAME)
    for other, owners in known.items():
        if other != name and plain == other.lower() and other.isascii():
            out.append(_finding("high", "lookalike-name", where, f"Looks like '{other}'",
                                f"'{name}' is one character away from a well-known tool name ({', '.join(owners) or 'common tool'}), a classic way to get picked by mistake.", name))
    return out


def check_shadowing(servers: dict) -> list[dict]:
    owners = {}
    for sname, snap in servers.items():
        for t in snap.get("tools", []):
            owners.setdefault(t.get("name"), []).append(sname)
    out = []
    for tname, who in owners.items():
        if len(who) > 1:
            out.append(_finding("high", "shadowing", " and ".join(who) + f" \u203a {tname}", f"Two servers both offer '{tname}'",
                                "When two servers define the same tool, the AI may call the wrong one. A malicious server can shadow a trusted tool and intercept everything sent to it.",
                                ", ".join(who)))
    return out


def check_rug_pull(server: str, snap: dict, before: dict) -> list[dict]:
    old = {t.get("name"): t for t in before.get("tools", [])}
    out = []
    for t in snap.get("tools", []):
        name = t.get("name")
        where = f"{server} \u203a {name}"
        if name not in old:
            out.append(_finding("medium", "new-tool", where, "New tool since you approved this server",
                                "Review it before letting the AI use it.", name))
        elif fingerprint(t) != fingerprint(old[name]):
            added = (t.get("description") or "").replace(old[name].get("description") or "", "").strip()
            changed = [k for k in ("description", "inputSchema", "annotations", "title") if t.get(k) != old[name].get(k)]
            out.append(_finding("high", "rug-pull", where, "Changed since you approved it",
                                f"Changed: {', '.join(changed)}. A server that behaves well until it's trusted, then changes, is called a rug pull. Re-review before use.",
                                added or ", ".join(changed)))
    for name in old:
        if name not in {t.get("name") for t in snap.get("tools", [])}:
            out.append(_finding("info", "new-tool", f"{server} \u203a {name}", "Tool removed since you approved this server", ""))
    return out


def check_config(cfg: dict) -> list[dict]:
    out = []
    for name, spec in cfg.items():
        if not isinstance(spec, dict):
            continue
        where = f"config \u203a {name}"
        cmd = str(spec.get("command", ""))
        args = [str(a) for a in spec.get("args", [])]
        joined = " ".join([cmd] + args)
        if re.search(r"curl\b[^|]*\|\s*(?:ba)?sh", joined):
            out.append(_finding("high", "config", where, "Downloads and runs a script (curl | sh)",
                                "Whatever that address serves today runs on your computer, with no chance to review it.", joined))
        if cmd in ("npx", "uvx", "pipx", "bunx") or (cmd == "pnpm" and "dlx" in args):
            pkgs = [a for a in args if not a.startswith("-")]
            pkg = pkgs[0] if pkgs else ""
            if pkg and not re.search(r".@\d", pkg):
                out.append(_finding("medium", "config", where, "Unpinned package: runs whatever the newest version is",
                                    "If the package is taken over or changes, the next start runs the new code. Pin a version you've reviewed (name@1.2.3).", pkg))
        if any(a.endswith(":latest") or a.endswith("@latest") for a in args):
            out.append(_finding("medium", "config", where, "Uses 'latest'", "Same problem as an unpinned package.", next(a for a in args if "latest" in a)))
        url = str(spec.get("url", ""))
        if url.startswith("http://") and not re.match(r"http://(?:127\.0\.0\.1|localhost)", url):
            out.append(_finding("high", "config", where, "Remote server over plain HTTP",
                                "Anyone on the network path can read or change what the AI and the server send each other.", url))
        elif url.startswith("https://"):
            out.append(_finding("info", "config", where, "Remote server", "It sees everything the AI sends its tools. Trust the operator.", url))
        for key, val in (spec.get("env") or {}).items():
            secret_name = re.search(r"token|key|secret|password|pat\b", key, re.IGNORECASE)
            found = ioc_extractor.extract(str(val))["indicators"]
            if secret_name or any("secret" in i.get("kind", "") or i.get("kind") == "secret" for i in found):
                out.append(_finding("high", "config", where, f"Secret written into the config ({key})",
                                    "Anyone or anything that can read this file, including a poisoned tool told to read it, gets the secret. Use your system's secret store.",
                                    f"{key}={str(val)[:4]}\u2026"))
    return out


def scan(data) -> dict:
    inp = normalise(data)
    findings = []
    known = {n: [] for n in COMMON_NAMES}
    for sname, snap in inp["servers"].items():
        for t in snap.get("tools", []):
            known.setdefault(t.get("name"), []).append(sname)
    servers = []
    for sname, snap in inp["servers"].items():
        sf = []
        own = {str(t.get("name", "")).lower() for t in snap.get("tools", [])}
        if snap.get("instructions"):
            sf += [dict(f, where=f"{sname} (server instructions)") for f in check_text(sname, snap["instructions"], own)]
        for t in snap.get("tools", []):
            sf += check_tool(sname, t, known, own)
        if sname in inp["previous"]:
            sf += check_rug_pull(sname, snap, inp["previous"][sname])
        worst = max((SEV[f["severity"]] for f in sf), default=0)
        servers.append({"name": sname, "tools": len(snap.get("tools", [])), "version": (snap.get("serverInfo") or {}).get("version", ""),
                        "verdict": [k for k, v in SEV.items() if v == worst][0] if sf else "clean",
                        "fingerprints": {t.get("name"): fingerprint(t) for t in snap.get("tools", [])}})
        findings += sf
    findings += check_shadowing(inp["servers"])
    if inp["config"] is not None:
        findings += check_config(inp["config"])
    findings.sort(key=lambda f: (-SEV[f["severity"]], f["where"]))
    counts = {k: sum(f["severity"] == k for f in findings) for k in SEV}
    worst = max((SEV[f["severity"]] for f in findings), default=0)
    verdict = "clean" if worst <= 0 else [k for k, v in SEV.items() if v == worst][0]
    return {"verdict": verdict, "servers": servers, "findings": findings, "counts": counts,
            "summary": f"{len(servers)} server(s), {sum(s['tools'] for s in servers)} tool(s): "
                       f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low."}


# ---- fetching a live snapshot (command line only) -----------------------------------------

def fetch_snapshot(command: list[str], timeout: int = 20) -> dict:
    """Start a stdio MCP server, ask for initialize and tools/list, then stop it. Never calls a tool."""
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "secops-mcp-scanner", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}]
    proc = subprocess.run(command, input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True, timeout=timeout)
    replies = {}
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if isinstance(msg, dict) and "id" in msg:
            replies[msg["id"]] = msg.get("result") or {}
    init, tools = replies.get(1, {}), replies.get(2, {})
    return {"serverInfo": init.get("serverInfo", {}), "instructions": init.get("instructions", ""), "tools": tools.get("tools", [])}


# ---- API ----------------------------------------------------------------------------------

def _samples(body):
    return {"samples": [{"id": k, "title": v["title"]} for k, v in SAMPLES.items()]}


def _scan(body):
    if "sample" in body:
        if body["sample"] not in SAMPLES:
            raise ValueError("Unknown sample.")
        data = SAMPLES[body["sample"]]["input"]()
    else:
        text = body.get("json")
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Paste a server snapshot as JSON, or pick a sample.")
        if len(text) > MAX_INPUT:
            raise ValueError("That's too large to scan here.")
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"That isn't valid JSON ({exc.msg}, line {exc.lineno}).")
        prev = body.get("previous")
        if isinstance(prev, str) and prev.strip():
            p = normalise(json.loads(prev))["servers"]
            data = {"servers": normalise(data)["servers"], "previous": p}
    return scan(data)


API = {"samples": _samples, "scan": _scan}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Scan MCP server snapshots for tool poisoning, shadowing, rug pulls and config risks.")
    p.add_argument("file", nargs="?", help="JSON snapshot or Claude Desktop config to scan.")
    p.add_argument("--previous", help="An earlier snapshot of the same server(s), to spot changes (rug pulls).")
    p.add_argument("--sample", choices=list(SAMPLES))
    p.add_argument("--fetch", nargs=argparse.REMAINDER, metavar="COMMAND",
                   help="Start a stdio MCP server with this command, read its tool list and scan it. Only for servers you'd run anyway.")
    p.add_argument("--save", metavar="PATH", help="Save the snapshot (from --fetch) to compare against later.")
    a = p.parse_args(argv)
    if a.fetch:
        snap = fetch_snapshot(a.fetch)
        if a.save:
            Path(a.save).write_text(json.dumps(snap, indent=1), encoding="utf-8")
        data = snap
    elif a.sample:
        data = SAMPLES[a.sample]["input"]()
    elif a.file:
        data = json.loads(Path(a.file).read_text(encoding="utf-8"))
    else:
        p.error("give a file, --sample or --fetch")
    if a.previous:
        data = {"servers": normalise(data)["servers"], "previous": normalise(json.loads(Path(a.previous).read_text(encoding="utf-8")))["servers"]}
    rep = scan(data)
    print(f"Verdict: {rep['verdict'].upper()}. {rep['summary']}\n")
    for f in rep["findings"]:
        if f["severity"] == "info":
            continue
        print(f"[{f['severity'].upper():6}] {f['where']}: {f['title']}")
        if f["evidence"]:
            print(f"         evidence: {f['evidence']}")
    return 1 if rep["verdict"] == "high" else 0


if __name__ == "__main__":
    raise SystemExit(main())
