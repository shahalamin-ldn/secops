#!/usr/bin/env python3
"""Attack path diagrammer: draw an attacker's route step by step, with the official name
for each move, and see which tools in this toolbox would catch each step.

Steps are MITRE ATT&CK (v20.1) or ATLAS (AI-specific) techniques, using the data shipped
with the ATT&CK tagger next door, so names and tactics are MITRE's own. Each step is
checked against MITRE's tactic list, and the path can be exported as an ATT&CK Navigator
layer, Markdown or JSON.

Built on one assumption: attackers routinely use AI agents. ATLAS techniques sit beside
ATT&CK ones so a path can show an AI agent being hijacked (indirect prompt injection, tool
invocation, exfiltration through the agent's own tools) as plainly as a phishing email.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "attack-tagger-python"))  # the tagger imports its hints module
_spec = importlib.util.spec_from_file_location("secops_path_tagger", REPO / "attack-tagger-python" / "attack_tagger.py")
tagger = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tagger)
DATA = tagger.load_data()
MAX_STEPS = 30
ID_RE = re.compile(r"^(?:AML\.)?T\d{4}(?:\.\d{3})?$")

# Which tools in this toolbox would notice each technique (by ID prefix). Honest gaps are left empty.
COVERAGE = {
    "T1566": ["IOC extractor", "Alert triage simulator"], "T1110": ["Login story builder", "Login baseline profiler", "User risk scoring"],
    "T1621": ["Login story builder"], "T1078": ["Login baseline profiler", "Login story builder"],
    "T1098.005": ["Login story builder"], "T1564.008": ["Login story builder"], "T1114.003": ["Login story builder"],
    "T1059": ["Command length detector", "Process tree mapper"], "T1204.002": ["Process tree mapper", "Rare binary detector", "Path anomaly detector"],
    "T1036": ["Path anomaly detector", "Rare binary detector"], "T1027": ["Command length detector"], "T1105": ["Process tree mapper", "New destinations tracker"],
    "T1071": ["New destinations tracker"], "T1567": ["New destinations tracker"], "T1048": ["New destinations tracker"],
    "T1486": ["File activity diff checker"], "T1490": ["File activity diff checker", "Process tree mapper"], "T1685": ["Service restart monitor"],
    "T1489": ["Service restart monitor"], "T1046": ["Recon lab (shows your exposure)"], "T1552": ["Privilege discovery", "File activity diff checker"],
    "T1195": ["Process tree mapper", "File activity diff checker"], "T1530": ["Login story builder"],
    "AML.T0051": ["IOC extractor", "Case evidence correlation", "False positive explainer"], "AML.T0053": ["Process tree mapper", "User risk scoring"],
    "AML.T0086": ["New destinations tracker"], "AML.T0024": ["New destinations tracker"],
}


def coverage(tid: str) -> list[str]:
    best = ""
    for k in COVERAGE:
        if (tid == k or tid.startswith(k + ".")) and len(k) > len(best):
            best = k
    return COVERAGE.get(best, [])


def catalog() -> dict:
    tactics, techniques = [], {}
    for fw in ("attack", "atlas"):
        d = DATA[fw]
        for t in d["tactics"]:
            key = f"{fw}:{t['shortname']}"
            tactics.append({"key": key, "name": ("ATLAS: " if fw == "atlas" else "") + t["name"], "framework": fw})
            techniques[key] = []
        for tid, t in sorted(d["techniques"].items()):
            for tac in t["tactics"]:
                if f"{fw}:{tac}" in techniques:
                    techniques[f"{fw}:{tac}"].append([tid, tagger.full_name(fw, tid)])
    return {"tactics": tactics, "techniques": techniques, "versions": {"attack": DATA["attack"]["meta"]["version"], "atlas": DATA["atlas"]["meta"]["version"]}}


def build(steps: list, title: str = "") -> dict:
    if not isinstance(steps, list) or not steps:
        raise ValueError("Add at least one step.")
    if len(steps) > MAX_STEPS:
        raise ValueError(f"At most {MAX_STEPS} steps.")
    out, warnings = [], []
    for n, s in enumerate(steps, 1):
        if not isinstance(s, dict):
            raise ValueError(f"Step {n} isn't an object.")
        tid = str(s.get("technique", "")).strip().upper()
        if not ID_RE.match(tid):
            raise ValueError(f"Step {n}: '{tid[:20]}' isn't a technique ID like T1566.002 or AML.T0051.001.")
        fw = "atlas" if tid.startswith("AML.") else "attack"
        t = DATA[fw]["techniques"].get(tid)
        if t is None:
            raise ValueError(f"Step {n}: {tid} isn't in {('ATLAS ' + DATA['atlas']['meta']['version']) if fw == 'atlas' else 'ATT&CK v' + DATA['attack']['meta']['version']}.")
        tac = str(s.get("tactic", "")).split(":")[-1] or t["tactics"][0]
        if tac not in t["tactics"]:
            warnings.append(f"Step {n}: MITRE doesn't list {tid} under that tactic; using {DATA[fw]['tactic_index'][t['tactics'][0]]['name']}.")
            tac = t["tactics"][0]
        caught = coverage(tid)
        out.append({"n": n, "id": tid, "name": tagger.full_name(fw, tid), "framework": fw, "tactic": tac, "tactic_name": DATA[fw]["tactic_index"][tac]["name"],
                    "order": DATA[fw]["tactic_order"][tac] + (100 if fw == "atlas" else 0), "url": t["url"], "summary": t["summary"][:300],
                    "note": _clean(s.get("note", ""), 200), "caught_by": caught})
    gaps = [s for s in out if not s["caught_by"]]
    title = _clean(title, 100) or "Attack path"
    return {"title": title, "steps": out, "warnings": warnings, "gaps": [f"Step {s['n']} ({s['id']} {s['name']})" for s in gaps],
            "coverage": round(100 * (len(out) - len(gaps)) / len(out)), "ai_steps": sum(1 for s in out if s["framework"] == "atlas"),
            "navigator": navigator(title, out), "markdown": markdown(title, out, gaps)}


def _clean(s, limit) -> str:
    s = re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff<>`]", "", str(s or ""))
    return re.sub(r"\bhttp(s?)://", r"hxxp\1://", s, flags=re.I)[:limit].strip()


def navigator(title: str, steps: list) -> dict:
    """An ATT&CK Navigator layer (format 4.5). ATT&CK steps only; Navigator doesn't show ATLAS."""
    return {"name": title, "versions": {"attack": DATA["attack"]["meta"]["version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack", "description": "Made with the secops attack path diagrammer",
            "techniques": [{"techniqueID": s["id"], "tactic": s["tactic"], "color": "#ec4647" if not s["caught_by"] else "#f2a600",
                            "comment": f"Step {s['n']}" + (f": {s['note']}" if s["note"] else "") + ("" if s["caught_by"] else " (no tool here catches this)"), "enabled": True}
                           for s in steps if s["framework"] == "attack"],
            "legendItems": [{"label": "Caught by a tool in this toolbox", "color": "#f2a600"}, {"label": "Gap: nothing here catches it", "color": "#ec4647"}]}


def markdown(title, steps, gaps) -> str:
    lines = [f"# {title}", "", "| Step | Tactic | Technique | Note | Caught by |", "| --- | --- | --- | --- | --- |"]
    for s in steps:
        lines.append(f"| {s['n']} | {s['tactic_name']} | {s['id']} {s['name']} | {s['note']} | {', '.join(s['caught_by']) or '**gap**'} |")
    lines += ["", f"{len(steps) - len(gaps)} of {len(steps)} steps would be noticed by a tool in this toolbox."]
    return "\n".join(lines)


SAMPLES = {
    "phishing-to-ransomware": {"title": "Phishing email to ransomware", "steps": [
        {"technique": "T1566.002", "note": "Bonus letter link"}, {"technique": "T1204.002", "note": "Opens the macro document"},
        {"technique": "T1059.001", "note": "Hidden encoded PowerShell"}, {"technique": "T1105", "note": "certutil downloads the implant"},
        {"technique": "T1036.005", "note": "Fake svchost.exe in Public"}, {"technique": "T1003.001", "note": "Dumps passwords from memory"},
        {"technique": "T1685", "note": "Stops the EDR agent"}, {"technique": "T1490", "note": "Deletes shadow copies"}, {"technique": "T1486", "note": "Encrypts the file shares"}]},
    "hijacked-ai-agent": {"title": "Support AI agent hijacked by a ticket", "steps": [
        {"technique": "T1566", "note": "Attacker emails a support ticket"}, {"technique": "AML.T0051.001", "note": "Hidden 'system note' in the ticket"},
        {"technique": "AML.T0053", "note": "Agent calls its export tool"}, {"technique": "T1213", "note": "Customer records pulled from the CRM"},
        {"technique": "AML.T0086", "note": "Agent emails the export out"}]},
    "spray-to-inbox": {"title": "Password spray to inbox takeover", "steps": [
        {"technique": "T1110.003", "note": "206 accounts in 3 minutes"}, {"technique": "T1621", "note": "23 prompts at 2am"},
        {"technique": "T1078", "note": "Signs in from a hosting provider"}, {"technique": "T1098.005", "note": "Adds their own phone"},
        {"technique": "T1564.008", "note": "Hides security emails"}, {"technique": "T1530", "note": "300 payroll files in 5 minutes"}]},
}

API = {"catalog": lambda body: {**catalog(), "samples": SAMPLES},
       "build": lambda body: build(body.get("steps"), body.get("title", ""))}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Draw an attack path from ATT&CK and ATLAS technique IDs.")
    p.add_argument("ids", nargs="*", help="Technique IDs in order, e.g. T1566.002 T1204.002 T1059.001")
    p.add_argument("--sample", choices=sorted(SAMPLES))
    p.add_argument("--format", choices=["markdown", "navigator", "json"], default="markdown")
    a = p.parse_args(argv)
    try:
        if a.ids:
            r = build([{"technique": i} for i in a.ids])
        else:
            s = SAMPLES[a.sample or "hijacked-ai-agent"]
            r = build(s["steps"], s["title"])
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(r["markdown"] if a.format == "markdown" else json.dumps(r["navigator"] if a.format == "navigator" else r, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
