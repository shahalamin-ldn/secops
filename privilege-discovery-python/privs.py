#!/usr/bin/env python3
"""Privilege discovery: a read-only report of what your own account can do on your own
computer.

It runs the same harmless commands an attacker runs first after getting in (whoami /all on
Windows; id and sudo -n -l elsewhere) and looks for files that exist, without reading
secrets: it lists admin-level groups, powerful privileges, cloud and AI tool logins, SSH
keys, and environment variables whose names suggest secrets (names only, never values).

Rules it keeps: it only reads, it never changes anything, it never prints a secret's
value, and it only looks at the computer it runs on.

Built on one assumption: attackers routinely use AI agents, including the ones developers
install themselves. Any AI agent you run inherits everything in this report, so the report
ends with "what an AI agent running as you could do".
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

SECRET_NAME = re.compile(r"(key|token|secret|passw|pwd|credential|auth|cookie|session)", re.I)
POWER_GROUPS = {"sudo": "can run anything as root (sudo)", "wheel": "can run anything as root (wheel)", "admin": "administrator (macOS admin)",
                "docker": "can start containers as root: effectively root on this machine", "lxd": "can start root containers (lxd)",
                "libvirt": "can manage virtual machines", "adm": "can read system logs", "disk": "can read raw disks",
                "administrators": "local administrator", "domain admins": "domain administrator: every machine in the domain",
                "backup operators": "can read any file through backup rights", "remote desktop users": "can sign in remotely"}
POWER_PRIVS = {"sedebugprivilege": "can read other programs' memory (used to steal passwords from LSASS)",
               "seimpersonateprivilege": "can impersonate other users (the 'potato' family of escalations)",
               "sebackupprivilege": "can read any file, ignoring permissions", "serestoreprivilege": "can overwrite any file",
               "setakeownershipprivilege": "can take ownership of any file", "seloaddriverprivilege": "can load kernel drivers"}
LOGINS = [  # (label, path relative to home, what it means)
    ("AWS CLI credentials", ".aws/credentials", "cloud keys an agent or attacker can use"),
    ("Azure CLI login", ".azure", "a signed-in Azure session"),
    ("Google Cloud login", ".config/gcloud", "a signed-in Google Cloud session"),
    ("Kubernetes config", ".kube/config", "access to clusters"),
    ("SSH private keys", ".ssh", "keys that may open other servers"),
    ("Git credentials", ".git-credentials", "saved Git passwords or tokens"),
    ("npm token", ".npmrc", "can publish packages"),
    ("Docker login", ".docker/config.json", "registry credentials"),
    ("GitHub CLI login", ".config/gh", "a signed-in GitHub session"),
    ("Claude Code settings", ".claude", "an AI coding agent configured for this account"),
    ("Cursor settings", ".cursor", "an AI coding agent configured for this account"),
    ("MCP config (Claude Desktop)", "Library/Application Support/Claude/claude_desktop_config.json", "AI tool servers the assistant can call"),
    ("MCP config (Claude Desktop, Windows)", "AppData/Roaming/Claude/claude_desktop_config.json", "AI tool servers the assistant can call"),
    ("Continue settings", ".continue", "an AI coding assistant configured for this account"),
]


def _run(cmd: list[str]) -> str:
    """Run a read-only command with a timeout; never interactive."""
    if not shutil.which(cmd[0]):
        return ""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def gather() -> dict:
    """Facts about this account on this machine. Values of secrets are never collected."""
    home = Path.home()
    facts = {"user": getpass.getuser(), "machine": platform.node(), "system": f"{platform.system()} {platform.release()}",
             "groups": [], "privileges": [], "sudo": "", "is_root": False, "logins": [], "secret_env": [], "writable_path": []}
    if platform.system() == "Windows":
        out = _run(["whoami", "/all"])
        facts["groups"] = sorted({m.strip().split("\\")[-1] for m in re.findall(r"^(\S[^\r\n]*?)\s{2,}(?:Well-known group|Group|Alias|Label)", out, re.M)})
        facts["privileges"] = sorted({m.lower() for m in re.findall(r"^(Se\w+Privilege)\s+.*?\s(Enabled|Disabled)\s*$", out, re.M | re.I) for m in [m[0]]}) if out else []
        facts["is_root"] = "S-1-16-12288" in out  # high integrity level
    else:
        facts["is_root"] = os.geteuid() == 0 if hasattr(os, "geteuid") else False
        facts["groups"] = _run(["id", "-Gn"]).split()
        facts["sudo"] = _run(["sudo", "-n", "-l"])[:2000]  # -n: never ask for a password
    for label, rel, meaning in LOGINS:
        if (home / rel).exists():
            facts["logins"].append({"label": label, "path": "~/" + rel, "meaning": meaning})
    facts["secret_env"] = sorted(k for k in os.environ if SECRET_NAME.search(k) and os.environ.get(k))
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d and os.path.isdir(d) and os.access(d, os.W_OK) and not d.startswith(str(home)):
            facts["writable_path"].append(d)
    return facts


def report(f: dict) -> dict:
    findings = []

    def add(score, title, why, technique=""):
        findings.append({"score": score, "tone": "bad" if score >= 60 else "warn" if score >= 30 else "dim", "title": title, "why": why, "technique": technique})

    if f["is_root"]:
        add(90, "Running with full admin rights right now", ["This session is root or a high-integrity administrator. Everything below is moot: it can do anything."], "T1078.003 Local accounts")
    for g in f["groups"]:
        meaning = POWER_GROUPS.get(g.lower())
        if meaning:
            add(70 if g.lower() in ("sudo", "wheel", "admin", "docker", "administrators", "domain admins") else 45, f"Member of {g}", [f"{g}: {meaning}."], "T1069.001 Local groups")
    if "(ALL" in f.get("sudo", "") or "NOPASSWD" in f.get("sudo", ""):
        add(75, "Can use sudo" + (" without a password" if "NOPASSWD" in f["sudo"] else ""), ["sudo -n -l lists rules that allow commands as root." + (" NOPASSWD means anything running as you, including an AI agent, can become root silently." if "NOPASSWD" in f["sudo"] else "")], "T1548.003 Sudo and sudo caching")
    for p in f["privileges"]:
        meaning = POWER_PRIVS.get(p.lower())
        if meaning:
            add(65, f"Holds {p}", [f"{p}: {meaning}."], "T1134 Access token manipulation")
    for l in f["logins"]:
        ai = "AI" in l["meaning"]
        add(40 if ai else 35, l["label"], [f"{l['path']} exists: {l['meaning']}. Nothing was read from it."], "T1552.001 Credentials in files")
    if f["secret_env"]:
        add(40, f"{len(f['secret_env'])} environment variable(s) that look like secrets", [f"Names only: {', '.join(f['secret_env'][:12])}. Every program you start, including AI agents and their tools, can read these."], "T1552 Unsecured credentials")
    for d in f["writable_path"][:3]:
        add(55, f"Can write to a shared program folder: {d}", ["It's on your PATH and outside your home folder. A program planted here could be run by other users or by admin tasks."], "T1574.007 Path interception by PATH environment variable")
    findings.sort(key=lambda x: -x["score"])
    agent = [f"An AI agent you run (a coding assistant, an MCP tool server) runs as {f['user']} and can use everything listed here."]
    if any(x["title"].startswith(("Member of", "Can use sudo")) for x in findings):
        agent.append("That includes admin rights: one prompt injection in a file, web page or ticket it reads could become a command run as admin.")
    if f["logins"] or f["secret_env"]:
        agent.append("It can also read your cloud logins and secret variables, and send them anywhere it can reach.")
    agent.append("Give agents their own low-privilege account or a container, approve risky actions, and keep long-lived keys out of your environment.")
    findings.append({"score": 0, "tone": "warn", "title": "What an AI agent running as you could do", "why": agent, "technique": ""})
    for x in findings:
        x.setdefault("subtitle", "")
    return {
        "summary": f"{f['user']} on {f['machine']} ({f['system']}). Read-only: nothing was changed and no secret values were read.",
        "verdict": {"level": "bad" if any(x["score"] >= 60 for x in findings) else "warn" if any(x["score"] >= 30 for x in findings) else "good",
                    "label": f"{sum(1 for x in findings if x['score'] >= 30)} powerful thing(s) this account can do" if findings else "A low-privilege account",
                    "why": "What an attacker, or an AI agent, gets by running as this account."},
        "tiles": [[len(f["groups"]), "groups", "dim"], [len(f["logins"]), "cloud and AI logins found", "warn" if f["logins"] else "good"],
                  [len(f["secret_env"]), "secret-looking variables", "warn" if f["secret_env"] else "good"]],
        "findings": findings, "findings_title": "What this account can do", "facts": {k: v for k, v in f.items() if k != "sudo"},
    }


SAMPLE = {"user": "a.novak", "machine": "dev-07", "system": "Linux 6.8 (sample)", "is_root": False,
          "groups": ["a.novak", "sudo", "docker", "adm"], "privileges": [], "sudo": "(ALL : ALL) ALL\n(root) NOPASSWD: /usr/bin/systemctl",
          "logins": [{"label": "AWS CLI credentials", "path": "~/.aws/credentials", "meaning": "cloud keys an agent or attacker can use"},
                     {"label": "SSH private keys", "path": "~/.ssh", "meaning": "keys that may open other servers"},
                     {"label": "Claude Code settings", "path": "~/.claude", "meaning": "an AI coding agent configured for this account"},
                     {"label": "GitHub CLI login", "path": "~/.config/gh", "meaning": "a signed-in GitHub session"}],
          "secret_env": ["OPENAI_API_KEY", "GITHUB_TOKEN", "STRIPE_SECRET_KEY"], "writable_path": ["/usr/local/bin"]}


def _analyse(body):
    if body.get("sample"):
        return report(dict(SAMPLE))
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Open a report saved with `python privs.py --save`.")
    try:
        f = json.loads(t)
    except ValueError:
        raise ValueError("That isn't a saved report (JSON).")
    if not isinstance(f, dict) or "user" not in f:
        raise ValueError("That isn't a saved report.")
    f = {**{k: [] for k in ("groups", "privileges", "logins", "secret_env", "writable_path")}, "sudo": "", "is_root": False, "machine": "", "system": "", **f}
    return report(f)


API = {"analyse": _analyse, "discover": lambda body: report(gather())}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Read-only report of what your account can do on this computer.")
    p.add_argument("--sample", action="store_true", help="Show the sample report instead.")
    p.add_argument("--save", metavar="PATH", help="Save the facts as JSON (no secret values) to open in the web page.")
    a = p.parse_args(argv)
    facts = dict(SAMPLE) if a.sample else gather()
    if a.save:
        Path(a.save).write_text(json.dumps(facts, indent=2), encoding="utf-8")
    r = report(facts)
    print(r["summary"])
    for x in r["findings"]:
        print(f"{x['score']:>3} {x['title']}\n    " + "\n    ".join(x["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
