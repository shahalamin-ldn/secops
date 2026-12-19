#!/usr/bin/env python3
"""Rare binary execution detector: count every program by its fingerprint across all
machines and surface the odd ones out.

A program that runs on one machine out of forty, appeared this week, isn't signed, lives
in a folder users can write to, or uses a famous program's name with a different
fingerprint is worth a look. Programs that are rare but long-standing, signed and properly
installed (the build server's tools) are scored down, so the list stays short.

Built on one assumption: attackers routinely use AI agents, which can write a fresh tool
for every target. A brand-new fingerprint defeats lists of known-bad hashes, but it can't
avoid being rare. The sample includes an unsigned AI-assistant plugin dropped in Downloads.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PE = _load(REPO / "shared" / "samples" / "process_events.py", "secops_pe_rare")
USER_WRITABLE = re.compile(r"\\(temp|tmp|downloads|desktop|public|appdata\\roaming|appdata\\local\\temp|programdata)\\|\$recycle\.bin", re.I)
LAUNCHERS = re.compile(r"\\(winword|excel|powerpnt|outlook|acrord32|chrome|msedge|firefox|code-assistant|wmiprvse)\.exe$", re.I)


def _t(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def analyse(events: list[dict]) -> dict:
    hosts_all = {e["host"] for e in events}
    times = [t for t in (_t(e["time"]) for e in events) if t]
    end = max(times) if times else None
    groups = defaultdict(list)
    for e in events:
        groups[e["sha256"] or "name:" + PE.name(e["image"])].append(e)
    by_name_hosts = defaultdict(set)  # how widespread each program name is, across all fingerprints
    for k, es in groups.items():
        for e in es:
            by_name_hosts[PE.name(e["image"])].add(e["host"])
    findings, dist = [], {"1 machine": 0, "2 to 4": 0, "5 or more": 0}
    for k, es in groups.items():
        hosts = sorted({e["host"] for e in es})
        n = len(hosts)
        dist["1 machine" if n == 1 else "2 to 4" if n < 5 else "5 or more"] += 1
        if n > max(2, round(len(hosts_all) * 0.05)):
            continue
        first = min((_t(e["time"]) for e in es if _t(e["time"])), default=None)
        last = max((_t(e["time"]) for e in es if _t(e["time"])), default=None)
        name = PE.name(es[0]["image"])
        paths = sorted({e["image"] for e in es})
        signed = all(e["signed"] for e in es)
        why, score = [f"Runs on {n} of {len(hosts_all)} machines ({', '.join(hosts[:4])})."], 40 if n == 1 else 25
        if not signed:
            why.append("Not signed by a publisher.")
            score += 20
        if any(USER_WRITABLE.search(p) for p in paths):
            why.append("Runs from a folder ordinary users can write to.")
            score += 15
        if first and end and end - first < timedelta(days=1):
            why.append(f"First seen {first:%Y-%m-%d %H:%M}, in the last day of the data.")
            score += 15
        elif first and last and last - first >= timedelta(days=7) and signed and not any(USER_WRITABLE.search(p) for p in paths):
            why.append(f"Long-standing: seen since {first:%Y-%m-%d}, signed and properly installed.")
            score -= 30
        famous = len(by_name_hosts[name]) - n
        if famous >= 5:
            why.append(f"Uses the name {name}, which runs on {len(by_name_hosts[name])} machines, but with a different fingerprint: a lookalike.")
            score += 25
        parents = sorted({e["parent_image"] for e in es if e["parent_image"]})
        if any(LAUNCHERS.search(p) for p in parents):
            why.append(f"Started by {PE.name(next(p for p in parents if LAUNCHERS.search(p)))}, a program that shouldn't launch new tools.")
            score += 10
        score = max(0, min(100, score))
        if score < 30:
            continue
        findings.append({"score": score, "tone": "bad" if score >= 70 else "warn", "title": name, "subtitle": f"{n} machine(s), {len(es)} run(s)", "why": why,
                         "fields": [["Fingerprint", k if not k.startswith("name:") else "(none in the data)"], ["Path", "\n".join(paths[:3])], ["Machines", ", ".join(hosts)],
                                    ["Started by", "\n".join(parents[:3])], ["First seen", first.strftime("%Y-%m-%d %H:%M:%S") if first else ""], ["Signed", "yes" if signed else "no"]],
                         "technique": "T1036.005 Match legitimate name or location" if famous >= 5 else "T1204.002 Malicious file"})
    findings.sort(key=lambda f: (-f["score"], f["title"]))
    return {
        "summary": f"{len(events):,} runs of {len(groups)} distinct programs on {len(hosts_all)} machines.",
        "verdict": {"level": "bad" if any(f["score"] >= 70 for f in findings) else "warn" if findings else "good",
                    "label": f"{len(findings)} rare program(s) worth a look" if findings else "No suspicious rare programs",
                    "why": "Rare, new, unsigned or misnamed. Rare isn't bad on its own; the reasons say why each one made the list."},
        "tiles": [[len(groups), "distinct programs", "dim"], [dist["1 machine"], "run on only 1 machine", "warn"], [len(findings), "worth a look", "bad" if findings else "good"]],
        "findings": findings, "findings_title": "Rarest and oddest",
        "table": {"title": "How widespread programs are", "headers": ["Runs on", "#Programs"], "rows": [[k, v] for k, v in dist.items()]},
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
    p = argparse.ArgumentParser(description="Surface the rarest programs across machines.")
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
