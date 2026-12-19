#!/usr/bin/env python3
"""Suspicious parent-child process mapper: build the family tree of programs on every
machine and highlight the odd couples.

Some pairings are almost never innocent: Word or Excel starting PowerShell, WMI starting a
shell, PowerShell fetching files with certutil, anything starting a program from Temp.
Others are only odd for your company, so every parent-child pair is also counted across
all machines, and pairs never seen before score higher. A parent that starts dozens of
children in a minute is flagged as machine speed.

Built on one assumption: attackers routinely use AI agents. An AI coding assistant
legitimately starts git, test runners and shells, so that alone isn't flagged. What's
flagged is the assistant starting something new and unsigned (a plugin), or a shell under
it that downloads and runs code, or sweeps the disk at machine speed.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PE = _load(REPO / "shared" / "samples" / "process_events.py", "secops_pe_tree")
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "acrord32.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash.exe", "sh.exe"}
LOLBINS = {"certutil.exe", "bitsadmin.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "curl.exe", "wget.exe"}
ASSISTANTS = {"code-assistant.exe"}
DOWNLOAD_RUN = re.compile(r"\|\s*(?:ba)?sh\b|\bIEX\b|DownloadString|Invoke-WebRequest|curl\s|wget\s|-urlcache", re.I)
USER_WRITABLE = re.compile(r"\\(temp|downloads|public|appdata\\roaming)\\", re.I)
FAST = (20, 60)  # this many children within this many seconds


def rule(parent: str, child: str, ev: dict) -> tuple[int, str, str] | None:
    """Points, reason and ATT&CK technique for one parent-child pair, or None."""
    if parent in OFFICE and (child in SHELLS or child in LOLBINS):
        return 50, f"{parent} started {child}. Documents don't need shells: this is how malicious macros run.", "T1204.002 Malicious file"
    if parent in BROWSERS and child in SHELLS:
        return 40, f"The browser {parent} started {child}.", "T1189 Drive-by compromise"
    if parent == "wmiprvse.exe" and child in SHELLS:
        return 40, f"WMI started {child}: a common way to run commands remotely.", "T1047 Windows Management Instrumentation"
    if parent == "services.exe" and child in SHELLS:
        return 35, f"The service manager started {child}: a service that's really a command.", "T1543.003 Windows service"
    if parent in SHELLS and child in LOLBINS and DOWNLOAD_RUN.search(ev["command_line"]):
        return 35, f"{parent} used {child} to fetch something from the internet.", "T1105 Ingress tool transfer"
    if USER_WRITABLE.search(ev["image"]) and not ev["signed"]:
        return 30, f"{parent} started an unsigned program from a user-writable folder ({PE.name(ev['image'])}).", "T1204.002 Malicious file"
    if parent in ASSISTANTS and not ev["signed"]:
        return 35, f"The AI coding assistant started an unsigned program ({child}): likely a plugin or tool server installed by hand.", "T1195.001 Compromised software dependencies"
    if parent in ASSISTANTS and child in SHELLS and DOWNLOAD_RUN.search(ev["command_line"]):
        return 45, "The AI coding assistant started a shell that downloads and runs code. Assistants run tests and git; they shouldn't pipe the internet into a shell.", "T1059.004 Unix shell"
    return None


def analyse(events: list[dict]) -> dict:
    hosts = {e["host"] for e in events}
    pair_hosts = defaultdict(set)
    for e in events:
        pair_hosts[(PE.name(e["parent_image"]), PE.name(e["image"]))].add(e["host"])
    by_pid = {}
    children = defaultdict(list)
    for e in events:
        by_pid[(e["host"], str(e["pid"]))] = e
    for e in events:
        par = by_pid.get((e["host"], str(e["ppid"])))
        if par is not None and PE.name(par["image"]) == PE.name(e["parent_image"]) and par is not e:
            children[id(par)].append(e)
            e["_parent"] = par
    flagged = []
    for e in events:
        parent, child = PE.name(e["parent_image"]), PE.name(e["image"])
        r = rule(parent, child, e)
        rare = len(pair_hosts[(parent, child)]) <= 1
        kids = children.get(id(e), [])
        fast = 0
        if len(kids) >= FAST[0]:
            ts = sorted(datetime.fromisoformat(k["time"].replace("Z", "+00:00")) for k in kids)
            fast = max(sum(1 for t2 in ts if timedelta(0) <= t2 - t <= timedelta(seconds=FAST[1])) for t in ts)
        if not r and not (fast >= FAST[0]):
            continue
        why, score, tech = [], 0, ""
        if r:
            score, reason, tech = r
            why.append(reason)
        if rare:
            why.append(f"The pair {parent} → {child} has never been seen on any other machine.")
            score += 15
        if fast >= FAST[0]:
            why.append(f"Started {fast} child processes within {FAST[1]} seconds: machine speed, a script or an AI agent working through the disk.")
            score += 25
        flagged.append((e, min(100, score), why, tech))
    flagged_ids = {id(e) for e, *_ in flagged}
    findings, used = [], set()
    for e, score, why, tech in sorted(flagged, key=lambda x: -x[1]):
        top = e
        while "_parent" in top:  # climb to the top of this chain
            top = top["_parent"]
        if id(top) in used:
            continue
        used.add(id(top))
        chain_scores = [s for ev, s, _, _ in flagged if _is_under(ev, top)]
        chain_why = [w for ev, s, ws, _ in flagged if _is_under(ev, top) for w in ws]
        best = max(chain_scores + [score])
        findings.append({"score": best, "tone": "bad" if best >= 60 else "warn", "title": f"{PE.name(top['image'])} on {e['host']}",
                         "subtitle": f"{top['time']}, {sum(1 for ev, *_ in flagged if _is_under(ev, top))} odd link(s)", "why": list(dict.fromkeys(chain_why))[:8],
                         "tree": _tree(top, children, flagged_ids), "technique": tech,
                         "fields": [["Machine", e["host"]], ["Account", e["user"]], ["Started by", top["parent_image"]]]})
    pairs = Counter({k: len(v) for k, v in pair_hosts.items()})
    return {
        "summary": f"{len(events):,} process starts on {len(hosts)} machines; {len(pair_hosts)} distinct parent-child pairs.",
        "verdict": {"level": "bad" if any(f["score"] >= 60 for f in findings) else "warn" if findings else "good",
                    "label": f"{len(findings)} suspicious process chain(s)" if findings else "No odd couples",
                    "why": "Each finding shows the whole chain as a tree, with the odd links marked."},
        "tiles": [[len(findings), "suspicious chains", "bad" if findings else "good"], [len(flagged), "odd parent-child links", "warn"], [len(pair_hosts), "pairs learned", "dim"]],
        "findings": findings, "findings_title": "Odd couples",
        "table": {"title": "Most common parent-child pairs (what normal looks like)", "headers": ["Parent", "Child", "#Machines"],
                  "rows": [[p, c, n] for (p, c), n in pairs.most_common(10)]},
    }


def _is_under(ev, top) -> bool:
    while ev is not None:
        if ev is top:
            return True
        ev = ev.get("_parent")
    return False


def _tree(e, children, flagged_ids, depth=0) -> dict:
    kids = sorted(children.get(id(e), []), key=lambda k: k["time"])
    groups, order = {}, []
    for k in kids:  # collapse runs of identical children (40 x find.exe)
        key = PE.name(k["image"])
        if key in groups and not children.get(id(k)):
            groups[key]["more"] = groups[key].get("more", 0) + 1
            continue
        node = _tree(k, children, flagged_ids, depth + 1) if depth < 6 else {"name": PE.name(k["image"])}
        groups[key] = node
        order.append(node)
    return {"name": PE.name(e["image"]), "time": e["time"][11:19], "cmd": e["command_line"][:220].replace("http", "hxxp"),
            "flag": "odd" if id(e) in flagged_ids else "", "children": order}


def _api(body):
    if body.get("sample"):
        return analyse(PE.parse(PE.to_csv()))
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Send process events as text (CSV or JSON).")
    return analyse(PE.parse(t))


API = {"analyse": _api}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Highlight suspicious parent-child process pairs.")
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
        print(f"{f['score']:>3} {f['title']}: " + " ".join(f["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
