#!/usr/bin/env python3
"""Command length outlier detector: flags command lines that are far longer than what that
program normally runs, then shows what's inside them.

For every program (powershell.exe, cmd.exe, bash.exe...) it learns the usual command
length from all the events (median and spread, robust to a few odd ones). A command that
sits far outside its own program's normal is flagged, and its contents are unpacked:
base64 payloads are decoded (PowerShell's -EncodedCommand is UTF-16), and links, pipes
into a shell and chained steps are counted.

Built on one assumption: attackers routinely use AI agents, and AI writes long, chained
one-liners (query, filter, compress, upload in one go) far more readily than a person
typing. Decoded payloads are also checked for text aimed at AI tools.
"""
from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PE = _load(REPO / "shared" / "samples" / "process_events.py", "secops_pe")
_ioc = _load(REPO / "ioc-extractor-python" / "ioc_extractor.py", "secops_cmdlen_ioc")

MIN_LEN = 150           # never flag anything shorter
Z_FLAG = 8.0            # robust z-score (how many "typical spreads" above the median)
FEW_RUNS = 20           # below this, a program has no reliable normal yet
FEW_RUNS_LEN = 400
B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{60,}={0,2}(?![A-Za-z0-9+/=])")
URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'|;]+", re.I)
PIPE_SHELL = re.compile(r"\|\s*(?:ba|z)?sh\b|\|\s*iex\b|\bIEX\b|Invoke-Expression", re.I)


def decode(cmd: str) -> list[str]:
    """Decode base64 blobs, trying UTF-16 (PowerShell) and UTF-8."""
    out = []
    for m in B64.finditer(cmd):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except ValueError:
            continue
        for enc in ("utf-16-le", "utf-8"):
            try:
                text = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            if text and sum(c.isprintable() for c in text) / len(text) > 0.95:
                out.append(text)
                break
    return out


def _clean(s: str, limit=2000) -> str:
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", "", s)
    s = re.sub(r"\b(http|ftp)(s?)://", lambda m: m.group(1).replace("t", "x") + m.group(2) + "://", s, flags=re.I)
    return s[:limit]


def analyse(events: list[dict]) -> dict:
    by_prog = defaultdict(list)
    for e in events:
        by_prog[PE.name(e["image"])].append(e)
    stats = {}
    for prog, es in by_prog.items():
        lens = [len(e["command_line"]) for e in es]
        med = statistics.median(lens)
        mad = statistics.median(abs(x - med) for x in lens)
        p99 = sorted(lens)[max(0, int(len(lens) * 0.99) - 1)]
        stats[prog] = {"runs": len(lens), "median": med, "mad": mad, "p99": p99, "longest": max(lens)}
    findings = []
    for e in events:
        cmd = e["command_line"]
        n = len(cmd)
        s = stats[PE.name(e["image"])]
        hides = bool(PIPE_SHELL.search(cmd) or B64.search(cmd))
        if n < (80 if hides and s["runs"] < FEW_RUNS else MIN_LEN):
            continue
        z = (n - s["median"]) / (1.4826 * s["mad"] + 1)
        few = s["runs"] < FEW_RUNS
        # a program with no normal yet is still flagged when the long command also hides or pipes code
        if not ((not few and z >= Z_FLAG) or (few and (n >= FEW_RUNS_LEN or hides))):
            continue
        decoded = decode(cmd)
        blob = cmd + " " + " ".join(decoded)
        urls = URL.findall(blob)
        steps = len(re.findall(r";|\|(?!\|)|&&", blob)) + 1
        why = [f"{n} characters; {PE.name(e['image'])} usually runs about {int(s['median'])} (the longest before was {s['p99']} for 99% of runs)."
               if not few else f"{n} characters from a program seen only {s['runs']} time(s), so there's no normal to compare with."]
        score = min(100, int(30 + min(40, z)) if not few else 45)
        if decoded:
            why.append("Contains an encoded payload, decoded below. Encoding hides the real command from a quick look.")
            score += 15
        if urls:
            why.append(f"Reaches out to {len(set(urls))} address(es).")
            score += 10
        if PIPE_SHELL.search(blob):
            why.append("Downloads something and runs it straight away (piped into a shell, or Invoke-Expression).")
            score += 15
        if steps >= 4:
            why.append(f"{steps} steps chained into one line: the style of machine-written one-liners, typical of scripts and AI agents.")
            score += 5
        talks = _ioc is not None and _ioc.extract(blob)["summary"]["ai_agent_risk"] != "none"
        if talks:
            why.append("The command or its payload contains text aimed at AI tools.")
            score += 10
        score = min(100, score)
        fields = [["Time", e["time"]], ["Machine", e["host"]], ["Account", e["user"]], ["Program", e["image"]], ["Started by", e["parent_image"]],
                  ["Command", _clean(cmd)]]
        for d in decoded[:2]:
            fields.append(["Decoded", _clean(d)])
        findings.append({"score": score, "tone": "bad" if score >= 70 else "warn", "title": f"{PE.name(e['image'])} on {e['host']}",
                         "subtitle": f"{e['time']}, {n} characters", "why": why, "fields": fields, "technique": "T1027 Obfuscated files or information" if decoded else "T1059 Command and scripting interpreter",
                         "length": n, "z": round(z, 1)})
    findings.sort(key=lambda f: (-f["score"], -f["length"]))
    top = sorted(stats.items(), key=lambda kv: -kv[1]["runs"])[:12]
    return {
        "summary": f"{len(events):,} commands from {len(by_prog)} programs; {len(findings)} far longer than their program's normal.",
        "verdict": {"level": "bad", "label": f"{len(findings)} command(s) far too long", "why": "Each is unusually long for its own program. Open one to see what it decodes to."}
        if findings else {"level": "good", "label": "Nothing unusually long", "why": "Every command is within its program's normal range."},
        "tiles": [[len(events), "commands", "dim"], [len(by_prog), "programs learned", "dim"], [len(findings), "outliers", "bad" if findings else "good"],
                  [sum(1 for f in findings if any(k == "Decoded" for k, _ in f["fields"])), "with hidden payloads", "bad"]],
        "findings": findings[:200], "findings_title": "Longest for their program",
        "table": {"title": "What normal looks like, per program", "headers": ["Program", "#Runs", "#Usual length", "#99% are under", "#Longest"],
                  "rows": [[p, s["runs"], int(s["median"]), s["p99"], s["longest"]] for p, s in top]},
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
    p = argparse.ArgumentParser(description="Flag command lines far longer than their program's normal.")
    p.add_argument("file", nargs="?", help="Process events (CSV or JSON). Default: the sample.")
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
    for f in r["findings"][:10]:
        print(f"{f['score']:>3} {f['title']} ({f['subtitle']})\n    " + "\n    ".join(f["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
