#!/usr/bin/env python3
"""Command obfuscation playground: see how attackers disguise commands, and how a
detector takes the disguise off.

Two halves:
  disguise  takes a harmless command and shows it disguised six common ways (base64
            encoding, string splitting, backticks, carets, mixed case, character codes).
            Only a short allowlist of harmless commands can be disguised (Write-Output,
            Get-Date, whoami...), so this can't be used to hide anything real.
  reveal    takes any command (paste one from a log) and undoes those tricks step by step,
            scores how obfuscated it was, and shows the recovered command.

Built on one assumption: attackers routinely use AI agents, and a model can produce a new
disguise for every target, so matching exact strings fails. Detection has to undo the
disguise first and treat heavy obfuscation as a signal in itself. Recovered text is also
checked for instructions aimed at AI tools.
"""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SAFE = re.compile(r"^\s*(write-output|write-host|echo|get-date|get-process|get-service|get-childitem|dir|whoami|hostname|ipconfig|get-location|get-host)\b", re.I)
UNSAFE = re.compile(r"https?:|ftp:|\\\\|[;&|`$]|\b(iex|invoke|download|webclient|start-process|remove-item|del|rm|format|reg|net|sc|schtasks|certutil|bitsadmin|rundll32|regsvr32|mshta|frombase64)\b", re.I)


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_ioc = _load(REPO / "ioc-extractor-python" / "ioc_extractor.py", "secops_obf_ioc")


def disguise(command: str) -> dict:
    cmd = str(command or "").strip()
    if not cmd or len(cmd) > 120:
        raise ValueError("Give a short command (up to 120 characters).")
    if not SAFE.match(cmd) or UNSAFE.search(cmd):
        raise PermissionError("The playground only disguises harmless commands: Write-Output, Write-Host, echo, Get-Date, Get-Process, Get-Service, Get-ChildItem, dir, whoami, hostname, ipconfig, Get-Location. No links, pipes or chaining.")
    first, _, rest = cmd.partition(" ")
    enc = base64.b64encode(cmd.encode("utf-16-le")).decode()
    split = "+".join(f"'{first[i:i + 3]}'" for i in range(0, len(first), 3))
    # a backtick before a letter that isn't a PowerShell escape (`a `b `e `f `n `r `t `v `u `0) changes nothing when it runs
    ok = [i for i in range(1, len(first)) if first[i].isalpha() and first[i].lower() not in "abefnrtvu0"]
    picks = set(ok[::2]) or set(ok[:1])
    ticks = "".join(("`" if i in picks else "") + c for i, c in enumerate(first))
    mixed = "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(cmd))
    caret = "^".join(first) + (" " + rest if rest else "")
    chars = "(" + ",".join(str(ord(c)) for c in first) + ")"
    return {"command": cmd, "disguises": [
        {"name": "Base64 encoded", "how": "PowerShell runs a whole command given as UTF-16 base64. Nothing readable is left.", "text": f"powershell -NoProfile -EncodedCommand {enc}"},
        {"name": "String splitting", "how": "The command name is built from pieces at run time, so searching for the word finds nothing.", "text": f"& ({split}) {rest}".strip()},
        {"name": "Backticks", "how": "PowerShell ignores a backtick before most letters, so the word reads differently but runs the same.", "text": f"{ticks} {rest}".strip()},
        {"name": "Mixed case", "how": "Windows commands don't care about case; simple case-sensitive searches do.", "text": mixed},
        {"name": "Carets (cmd.exe)", "how": "cmd.exe drops a caret before a character, so e^c^h^o runs as echo.", "text": f"cmd /c {caret}"},
        {"name": "Character codes", "how": "The command name is stored as numbers and turned back into letters at run time.", "text": f"& ([string]::Join('', [char[]]{chars})) {rest}".strip()},
    ]}


def reveal(text: str) -> dict:
    s = str(text or "")
    if not s.strip():
        raise ValueError("Paste a command.")
    if len(s) > 20000:
        raise ValueError("That's too long (limit 20,000 characters).")
    steps, signals = [], []
    cur = s
    m = re.search(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})", cur, re.I)
    if m:
        try:
            dec = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-16-le")
            cur = dec
            steps.append({"step": "Decoded the -EncodedCommand base64 (UTF-16)", "result": dec[:2000]})
            signals.append(("base64 encoded command", 35))
        except (ValueError, UnicodeDecodeError):
            signals.append(("an encoded command that doesn't decode cleanly", 20))
    if re.search(r"[\w-]`[A-Za-z]", cur):
        n = len(re.findall(r"[\w-]`[A-Za-z]", cur))
        cur = re.sub(r"`(?=[A-Za-z])", "", cur)
        steps.append({"step": f"Removed {n} backtick(s) inside words", "result": cur[:2000]})
        signals.append(("backticks inside words", 15 + min(10, n)))
    if re.search(r"\w\^\w", cur):
        n = cur.count("^")
        cur = cur.replace("^", "")
        steps.append({"step": f"Removed {n} caret(s)", "result": cur[:2000]})
        signals.append(("carets inside words", 15 + min(10, n)))
    joins = re.findall(r"'[^']*'(?:\s*\+\s*'[^']*')+", cur)
    if joins:
        for j in joins:
            cur = cur.replace(j, "'" + "".join(re.findall(r"'([^']*)'", j)) + "'")
        steps.append({"step": f"Joined {len(joins)} split string(s)", "result": cur[:2000]})
        signals.append(("strings split into pieces", 20))
    codes = re.findall(r"\[char\[\]\]\s*\(([\d,\s]+)\)|\[char\]\s*(\d+)", cur, re.I)
    m2 = re.search(r"\[char\[\]\]\s*\(([\d,\s]+)\)", cur, re.I)
    if m2:
        word = "".join(chr(int(x)) for x in m2.group(1).split(",") if x.strip().isdigit() and int(x) < 0x110000)
        cur = cur.replace(m2.group(0), f"'{word}'")
        steps.append({"step": "Turned character codes back into letters", "result": cur[:2000]})
        signals.append(("character codes", 25))
    elif codes:
        signals.append(("character codes", 20))
    cur2 = re.sub(r"&\s*\(\s*\[string\]::join\(\s*''\s*,\s*'([^']*)'\s*\)\s*\)", r"\1", cur, flags=re.I)
    cur2 = re.sub(r"&\s*\(\s*'([^']*)'\s*\)", r"\1", cur2)
    if cur2 != cur:
        cur = cur2
        steps.append({"step": "Unwrapped the call operator around a built-up name", "result": cur[:2000]})
    letters = [c for c in re.sub(r"[^A-Za-z]", "", s)]
    if len(letters) >= 5:
        flips = sum(1 for a, b in zip(letters, letters[1:]) if a.isupper() != b.isupper())
        if flips / len(letters) > 0.45:
            signals.append(("random-looking mixed case", 10))
            steps.append({"step": "Normalised mixed case", "result": cur.lower()[:2000]})
    score = min(100, sum(p for _, p in signals))
    talks = _ioc is not None and _ioc.extract(cur)["summary"]["ai_agent_risk"] != "none"
    recovered = re.sub(r"\bhttp(s?)://", r"hxxp\1://", cur, flags=re.I)
    return {"input": re.sub(r"\bhttp(s?)://", r"hxxp\1://", s, flags=re.I)[:2000], "recovered": recovered[:4000], "steps": steps,
            "signals": [{"signal": n, "points": p} for n, p in signals], "score": score, "talks_to_ai": talks,
            "verdict": "Heavily disguised" if score >= 50 else "Somewhat disguised" if score >= 20 else "Not disguised"}


API = {"disguise": lambda body: disguise(body.get("command")), "reveal": lambda body: reveal(body.get("text"))}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Disguise a harmless command, or take the disguise off any command.")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("disguise")
    d.add_argument("command")
    r = sub.add_parser("reveal")
    r.add_argument("text")
    a = p.parse_args(argv)
    try:
        if a.cmd == "disguise":
            for x in disguise(a.command)["disguises"]:
                print(f"{x['name']}:\n  {x['text']}")
        else:
            res = reveal(a.text)
            for s in res["steps"]:
                print(f"- {s['step']}")
            print(f"{res['verdict']} ({res['score']}): {res['recovered']}")
    except (PermissionError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
