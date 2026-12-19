#!/usr/bin/env python3
"""Executable path anomaly detector: programs running from the wrong cupboard.

Flags:
  - system programs (svchost.exe, lsass.exe, powershell.exe...) running anywhere other
    than their real home: the classic disguise
  - lookalike names one letter away from a system program (scvhost.exe, lsas.exe)
  - programs running from folders anyone can write to (Temp, Downloads, Public, Roaming,
    ProgramData, the Recycle Bin), and DLLs loaded by rundll32 from those folders
  - double extensions (invoice.pdf.exe) and hidden characters in names
Odd-looking places that are normal in your company (Teams and OneDrive live in AppData on
every machine) are learned from how widespread they are, and scored down.

Built on one assumption: attackers routinely use AI agents, and agent tooling (plugins,
MCP servers, downloaded helpers) often runs straight out of Downloads or Temp, where
nobody installed it properly. The sample includes one.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PE = _load(REPO / "shared" / "samples" / "process_events.py", "secops_pe_paths")
SYSTEM = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "winlogon.exe", "smss.exe", "spoolsv.exe", "rundll32.exe", "powershell.exe",
          "cmd.exe", "conhost.exe", "taskhostw.exe", "dllhost.exe", "wininit.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "wmiprvse.exe"}
HOMES = re.compile(r"^c:\\windows\\(system32|syswow64)\\", re.I)
JUNK = [("Temp", re.compile(r"\\(windows\\)?temp\\|\\appdata\\local\\temp\\", re.I)), ("Downloads", re.compile(r"\\downloads\\", re.I)),
        ("Public", re.compile(r"\\users\\public\\", re.I)), ("Roaming", re.compile(r"\\appdata\\roaming\\", re.I)),
        ("ProgramData", re.compile(r"^c:\\programdata\\[^\\]+$", re.I)), ("Recycle Bin", re.compile(r"\$recycle\.bin", re.I)),
        ("Desktop", re.compile(r"\\desktop\\", re.I)), ("PerfLogs", re.compile(r"^c:\\perflogs\\", re.I)), ("Fonts", re.compile(r"\\windows\\fonts\\", re.I))]
DOUBLE = re.compile(r"\.(pdf|docx?|xlsx?|jpg|png|txt|zip)\.(exe|scr|com|bat|cmd|js|vbs|hta)$", re.I)
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
DLL_ARG = re.compile(r"rundll32(?:\.exe)?\s+\"?([^,\"]+\.dll)", re.I)


def _norm(path: str) -> str:
    """C:\\Users\\j.marsh\\AppData\\... -> c:\\users\\*\\appdata\\... so machines can be compared."""
    p = path.replace("/", "\\").lower()
    p = re.sub(r"^c:\\users\\(?!public\\)[^\\]+\\", r"c:\\users\\*\\", p)
    return p.rsplit("\\", 1)[0]


def _one_off(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


def check_path(image: str, cmd: str = "") -> list[tuple[int, str, str]]:
    """(points, reason, technique) for one program path."""
    out = []
    name = PE.name(image)
    low = image.replace("/", "\\").lower()
    if name in SYSTEM and not HOMES.search(low):
        out.append((50, f"{name} is a Windows system program, but this copy runs from {image.rsplit(chr(92), 1)[0]} instead of System32.", "T1036.005 Match legitimate name or location"))
    near = next((s for s in SYSTEM if _one_off(name, s)), None)
    if near:
        out.append((45, f"The name {name} is one letter away from the system program {near}.", "T1036.004 Masquerade task or service"))
    for label, rx in JUNK:
        if rx.search(low):
            out.append((25, f"Runs from {label}, a folder anyone can write to. Properly installed software lives in Program Files.", "T1204.002 Malicious file"))
            break
    if DOUBLE.search(name):
        out.append((40, f"Double extension ({name}): a document name hiding a program.", "T1036.007 Double file extension"))
    if HIDDEN.search(image):
        out.append((45, "The name contains invisible or right-to-left characters.", "T1036.002 Right-to-left override"))
    m = DLL_ARG.search(cmd or "")
    if m and any(rx.search(m.group(1).lower().replace("/", "\\") + "\\") or rx.search(m.group(1).lower()) for _, rx in JUNK):
        out.append((35, f"rundll32 loads a DLL from a user-writable folder: {m.group(1)}", "T1218.011 Rundll32"))
    return out


def analyse(events: list[dict]) -> dict:
    hosts_all = {e["host"] for e in events}
    folder_hosts = defaultdict(set)
    for e in events:
        folder_hosts[_norm(e["image"])].add(e["host"])
    seen, findings = {}, []
    for e in events:
        hits = check_path(e["image"], e["command_line"])
        if not hits:
            continue
        key = (e["host"], e["image"].lower(), e["command_line"] if "rundll32" in e["image"].lower() else "")
        if key in seen:
            seen[key]["runs"] += 1
            continue
        share = len(folder_hosts[_norm(e["image"])]) / max(1, len(hosts_all))
        score = sum(p for p, _, _ in hits)
        why = [r for _, r, _ in hits]
        masquerade = any(p >= 45 for p, _, _ in hits)
        junk_hit = any(r.startswith("Runs from") for _, r, _ in hits)
        if junk_hit and share >= 0.2 and not masquerade:  # only the folder points are forgiven
            why.append(f"But programs run from this folder on {share:.0%} of machines, so it looks like a normal install for your company.")
            score -= 35
        if not e["signed"]:
            why.append("Not signed by a publisher.")
            score += 10
        if PE.name(e["parent_image"]) in ("code-assistant.exe",):
            why.append("Started by an AI coding assistant: agent plugins and helpers often run straight from Downloads, uninstalled and unchecked.")
            score += 10
        score = max(0, min(100, score))
        if score < 25:
            continue
        f = {"score": score, "tone": "bad" if score >= 60 else "warn", "title": PE.name(e["image"]), "subtitle": f"{e['host']}, {e['time']}", "why": why,
             "fields": [["Path", e["image"]], ["Command", e["command_line"][:400]], ["Started by", e["parent_image"]], ["Account", e["user"]], ["Signed", "yes" if e["signed"] else "no"]],
             "technique": hits[0][2], "runs": 1}
        seen[key] = f
        findings.append(f)
    for f in findings:
        f["subtitle"] += f", {f['runs']} run(s)"
    findings.sort(key=lambda f: (-f["score"], f["title"]))
    common = sorted(((k, len(v)) for k, v in folder_hosts.items() if any(rx.search(k + "\\") for _, rx in JUNK) or "appdata" in k), key=lambda kv: -kv[1])[:8]
    return {
        "summary": f"{len(events):,} runs on {len(hosts_all)} machines; {len(folder_hosts)} distinct program folders.",
        "verdict": {"level": "bad" if any(f["score"] >= 60 for f in findings) else "warn" if findings else "good",
                    "label": f"{len(findings)} program(s) in the wrong place" if findings else "Everything runs from sensible places",
                    "why": "System programs away from home, lookalike names, and programs running from folders anyone can write to."},
        "tiles": [[len(findings), "in the wrong place", "bad" if findings else "good"], [sum(1 for f in findings if "system program" in " ".join(f["why"])), "disguised system programs", "bad"],
                  [len(folder_hosts), "folders seen", "dim"]],
        "findings": findings[:200], "findings_title": "Wrong cupboard",
        "table": {"title": "User-folder locations and how widespread they are (widespread = probably a normal install)", "headers": ["Folder", "#Machines"], "rows": [[k, n] for k, n in common]},
    }


def _api(body):
    if body.get("sample"):
        return analyse(PE.parse(PE.to_csv()))
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Send process events as text (CSV or JSON).")
    return analyse(PE.parse(t))


API = {"analyse": _api}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Flag programs running from odd places.")
    p.add_argument("file", nargs="?")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        r = analyse(PE.parse(Path(a.file).read_text(encoding="utf-8") if a.file else PE.to_csv()))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    print(r["summary"])
    for f in r["findings"]:
        print(f"{f['score']:>3} {f['title']} ({f['subtitle']}): " + " ".join(f["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
