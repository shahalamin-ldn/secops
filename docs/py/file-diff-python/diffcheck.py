#!/usr/bin/env python3
"""File activity diff checker: compare two snapshots of a folder and see what was added,
changed, deleted or renamed, with the changes that matter pulled to the top.

A snapshot is a list of files with their size, SHA-256 fingerprint and modified time.
Make one with `python diffcheck.py snapshot <folder> > before.csv` (read-only: it only
reads files to fingerprint them), then compare two with `python diffcheck.py compare
before.csv after.csv`, or use the web page.

Built on one assumption: attackers routinely use AI agents. So besides the classics
(mass encryption, ransom notes, new startup scripts, deleted logs), it watches the files
that tell AI coding assistants what to do and which tools to trust (AGENTS.md, CLAUDE.md,
.cursorrules, MCP server configs). Changing one of those is a quiet way to make a
developer's own AI work for the attacker.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

MAX_FILES = 200_000
BURST_FILES = 50          # changes inside BURST_SECONDS that look like a machine, not a person
BURST_SECONDS = 300
RISKY_EXT = {".exe", ".dll", ".scr", ".ps1", ".psm1", ".vbs", ".js", ".jse", ".bat", ".cmd", ".hta", ".lnk", ".msi", ".sh", ".py", ".jar", ".iso"}
RANSOM_EXT = {".lck", ".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".ransom", ".pay"}
RANSOM_NOTE = re.compile(r"(readme|restore|recover|decrypt|how[_ -]?to)[^/]*\.(txt|html?|hta)$", re.I)
AUTOSTART = re.compile(r"(start menu/programs/startup|/startup/|/etc/cron|/launchagents/|/launchdaemons/|/systemd/system/|/windows/system32/tasks/|\.bashrc$|\.zshrc$|\.profile$)", re.I)
LOGS = re.compile(r"(\.evtx$|/var/log/|\.log$|/logs?/)", re.I)
SECRETS = re.compile(r"(\.ssh/authorized_keys$|\.ssh/id_[a-z0-9]+$|\.aws/credentials$|\.env$|\.npmrc$|\.pypirc$|\.git-credentials$|\.kube/config$)", re.I)
AI_CONFIG = re.compile(r"(^|/)(agents\.md|claude\.md|gemini\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md|\.github/instructions/[^/]+\.md|mcp\.json|\.mcp\.json|claude_desktop_config\.json|\.cursor/rules/[^/]+|\.claude/settings(\.local)?\.json|\.continue/config\.(json|yaml))$", re.I)
BIDI = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


# ---------------------------------------------------------------- snapshots
def snapshot(folder: str) -> list[dict]:
    """Fingerprint every file under a folder. Reads only; follows no symlinks."""
    root = Path(folder)
    if not root.is_dir():
        raise ValueError(f"{folder} is not a folder")
    out = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules")]
        for name in files:
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            h = hashlib.sha256()
            try:
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                st = p.stat()
            except OSError:
                continue
            out.append({"path": p.relative_to(root).as_posix(), "size": st.st_size, "sha256": h.hexdigest(),
                        "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
            if len(out) > MAX_FILES:
                raise ValueError(f"More than {MAX_FILES:,} files; snapshot a smaller folder.")
    return out


def to_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=["path", "size", "sha256", "modified"])
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def parse(text: str, label: str) -> dict[str, dict]:
    text = (text or "").lstrip("\ufeff")
    if not text.strip():
        raise ValueError(f"The {label} snapshot is empty.")
    try:
        raw = json.loads(text) if text.lstrip().startswith("[") else list(csv.DictReader(io.StringIO(text)))
    except ValueError:
        raise ValueError(f"The {label} snapshot looks like JSON but doesn't parse.")
    if len(raw) > MAX_FILES:
        raise ValueError(f"The {label} snapshot has more than {MAX_FILES:,} files.")
    out = {}
    for n, r in enumerate(raw, 1):
        if not isinstance(r, dict) or not str(r.get("path", "")).strip():
            raise ValueError(f"{label} snapshot row {n} needs a path.")
        path = str(r["path"]).strip().replace("\\", "/")
        try:
            size = int(float(r.get("size") or 0))
        except ValueError:
            raise ValueError(f"{label} snapshot row {n}: size must be a number")
        out[path] = {"path": path, "size": size, "sha256": str(r.get("sha256", "")).strip().lower(), "modified": str(r.get("modified", "")).strip()}
    return out


def _t(s):
    try:
        t = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return None


# ---------------------------------------------------------------- comparing
def flags_for(path: str, kind: str) -> list[dict]:
    """Why this change matters, if it does."""
    low = "/" + path.lower()
    ext = PurePosixPath(low).suffix
    f = []
    if AI_CONFIG.search(low):
        f.append({"flag": "ai-config", "severity": "high", "why": "Tells an AI coding assistant what to do or which tools to trust. A changed instruction or a new MCP server can make a developer's own AI run the attacker's commands."})
    if BIDI.search(path):
        f.append({"flag": "hidden-characters", "severity": "high", "why": "The name contains invisible or right-to-left characters, a trick that makes a program look like a document (a name ending exe.pdf can really end .exe). The name is shown with those characters spelled out."})
    if kind in ("added", "changed", "renamed") and AUTOSTART.search(low):
        f.append({"flag": "autostart", "severity": "high", "why": "Runs automatically at start-up or on a schedule: a classic way to keep access."})
    if kind in ("added", "changed") and SECRETS.search(low):
        f.append({"flag": "secrets", "severity": "high", "why": "Holds keys or passwords, or controls who can log in (authorized_keys)."})
    if kind == "added" and RANSOM_NOTE.search(low):
        f.append({"flag": "ransom-note", "severity": "high", "why": "Named like a ransom note."})
    if kind in ("added", "renamed") and ext in RANSOM_EXT:
        f.append({"flag": "ransom-extension", "severity": "high", "why": f"Ends in {ext}, an extension ransomware gives to files it has encrypted."})
    if kind == "added" and ext in RISKY_EXT:
        f.append({"flag": "new-program", "severity": "medium", "why": f"A new {ext} file: something that can run."})
    if kind == "deleted" and LOGS.search(low):
        f.append({"flag": "log-deleted", "severity": "high", "why": "A log was deleted: attackers delete logs to cover their tracks."})
    return f


def compare(before_text: str, after_text: str) -> dict:
    before, after = parse(before_text, "before"), parse(after_text, "after")
    gone = {p: r for p, r in before.items() if p not in after}
    new = {p: r for p, r in after.items() if p not in before}
    changes = []
    # renames: a file that vanished and a new one with the same fingerprint
    by_hash = {}
    for p, r in gone.items():
        if r["sha256"]:
            by_hash.setdefault(r["sha256"], []).append(p)
    for p, r in list(new.items()):
        olds = by_hash.get(r["sha256"]) if r["sha256"] else None
        if olds:
            old = olds.pop(0)
            gone.pop(old)
            new.pop(p)
            changes.append({"kind": "renamed", "path": p, "from": old, "size": r["size"], "modified": r["modified"]})
    for p, r in new.items():
        changes.append({"kind": "added", "path": p, "size": r["size"], "modified": r["modified"]})
    for p, r in gone.items():
        changes.append({"kind": "deleted", "path": p, "size": r["size"], "modified": r["modified"]})
    for p in before.keys() & after.keys():
        a, b = before[p], after[p]
        if a["sha256"] != b["sha256"] or a["size"] != b["size"]:
            changes.append({"kind": "changed", "path": p, "size": b["size"], "was": a["size"], "modified": b["modified"]})
    # ransomware rename pattern: an old file deleted and the same name plus a ransom extension added
    added_paths = {c["path"]: c for c in changes if c["kind"] == "added"}
    for c in [c for c in changes if c["kind"] == "deleted"]:
        for ext in RANSOM_EXT:
            twin = added_paths.get(c["path"] + ext)
            if twin:
                twin["encrypted_from"] = c["path"]
                c["encrypted_to"] = twin["path"]
    for c in changes:
        c["flags"] = flags_for(c["path"], c["kind"])
        if BIDI.search(c["path"]):  # show the real name, with the invisible characters spelled out
            c["shown"] = BIDI.sub(lambda m: f"[U+{ord(m.group()):04X}]", c["path"])
        if c.get("encrypted_from"):
            c["flags"].insert(0, {"flag": "encrypted", "severity": "high", "why": f"Replaces {c['encrypted_from']}: same name, new ransom extension, different contents."})
    order = {"high": 0, "medium": 1, None: 2}
    changes.sort(key=lambda c: (order[c["flags"][0]["severity"] if c["flags"] else None], c["kind"], c["path"]))
    burst = _burst([c for c in changes if c["kind"] != "deleted"])
    summary = Counter(c["kind"] for c in changes)
    flagged = Counter(f["flag"] for c in changes for f in c["flags"])
    return {"before": len(before), "after": len(after), "counts": {k: summary.get(k, 0) for k in ("added", "changed", "deleted", "renamed")},
            "flags": dict(flagged), "burst": burst, "verdict": verdict(flagged, burst, summary), "changes": changes[:5000],
            "truncated": len(changes) > 5000, "extensions": _new_extensions(changes)}


def _burst(changes):
    times = sorted(t for t in (_t(c["modified"]) for c in changes) if t)
    best = None
    j = 0
    for i in range(len(times)):
        while (times[i] - times[j]).total_seconds() > BURST_SECONDS:
            j += 1
        n = i - j + 1
        if n >= BURST_FILES and (best is None or n > best["files"]):
            best = {"files": n, "start": times[j].strftime("%Y-%m-%d %H:%M:%S"), "end": times[i].strftime("%Y-%m-%d %H:%M:%S"),
                    "seconds": int((times[i] - times[j]).total_seconds())}
    return best


def _new_extensions(changes):
    exts = Counter(PurePosixPath(c["path"].lower()).suffix for c in changes if c["kind"] in ("added", "renamed"))
    return [{"ext": e or "(none)", "files": n} for e, n in exts.most_common(6)]


def verdict(flagged, burst, summary) -> dict:
    if flagged.get("encrypted") or flagged.get("ransom-note") or (burst and flagged.get("ransom-extension")):
        return {"level": "bad", "label": "Looks like ransomware", "why": "Files replaced by encrypted copies, a ransom note, or both. Isolate the machine now; don't power it off."}
    if flagged.get("ai-config") or flagged.get("autostart") or flagged.get("secrets") or flagged.get("log-deleted") or flagged.get("hidden-characters"):
        return {"level": "warn", "label": "Changes worth checking", "why": "Something that controls start-up, logins, logs or an AI assistant changed. Confirm someone meant to."}
    if burst:
        return {"level": "warn", "label": "A lot changed very fast", "why": f"{burst['files']} files in {burst['seconds']} seconds is machine speed. Find out what did it."}
    return {"level": "good", "label": "Ordinary changes", "why": "Nothing stands out."}


# ---------------------------------------------------------------- sample
def sample() -> tuple[str, str]:
    """A made-up finance share, before and after a bad night."""
    import random
    rng = random.Random(4)
    fp = lambda s: hashlib.sha256(s.encode()).hexdigest()
    before = []
    for n in range(120):
        before.append({"path": f"Finance/2026/invoice-{n:03d}.xlsx", "size": 20000 + n * 37, "sha256": fp(f"inv{n}"), "modified": f"2026-12-{1 + n % 14:02d}T10:{n % 60:02d}:00Z"})
    before += [
        {"path": "Finance/notes/budget-plan.docx", "size": 54000, "sha256": fp("plan"), "modified": "2026-12-10T15:00:00Z"},
        {"path": "Finance/old-report.pdf", "size": 900000, "sha256": fp("report"), "modified": "2026-11-02T09:00:00Z"},
        {"path": "Logs/Security.evtx", "size": 20971520, "sha256": fp("log"), "modified": "2026-12-15T01:59:00Z"},
        {"path": "dev/payments-api/AGENTS.md", "size": 1800, "sha256": fp("agents"), "modified": "2026-11-20T12:00:00Z"},
        {"path": "dev/payments-api/.vscode/mcp.json", "size": 300, "sha256": fp("mcp"), "modified": "2026-11-20T12:00:00Z"},
        {"path": "dev/payments-api/src/app.py", "size": 8000, "sha256": fp("app"), "modified": "2026-12-12T16:00:00Z"},
    ]
    after = [dict(r) for r in before]
    # ordinary work: two edits and a tidy rename
    after[120]["sha256"], after[120]["size"], after[120]["modified"] = fp("plan2"), 55100, "2026-12-15T11:20:00Z"
    after[125]["sha256"], after[125]["size"], after[125]["modified"] = fp("app2"), 8150, "2026-12-15T14:05:00Z"
    after[121]["path"] = "Finance/archive/old-report.pdf"
    # the bad night: 80 invoices encrypted in about three minutes
    for n in range(80):
        r = after[n]
        r["path"] += ".lck"
        r["sha256"] = fp(f"enc{n}")
        r["size"] += 512
        r["modified"] = f"2026-12-16T02:{11 + n // 30:02d}:{(n * 2) % 60:02d}Z"
    after += [
        {"path": "Finance/README_RESTORE_FILES.txt", "size": 2400, "sha256": fp("note"), "modified": "2026-12-16T02:14:00Z"},
        {"path": "Users/j.marsh/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/update.vbs", "size": 1200, "sha256": fp("vbs"), "modified": "2026-12-16T02:05:00Z"},
        {"path": "Users/j.marsh/Downloads/Q4-bonus-letter\u202excod.exe", "size": 410000, "sha256": fp("rtlo"), "modified": "2026-12-16T01:58:00Z"},
    ]
    after = [r for r in after if r["path"] != "Logs/Security.evtx"]
    for r in after:
        if r["path"].endswith("AGENTS.md"):
            r["sha256"], r["size"], r["modified"] = fp("agents2"), 2300, "2026-12-16T02:02:00Z"
        if r["path"].endswith("mcp.json"):
            r["sha256"], r["size"], r["modified"] = fp("mcp2"), 520, "2026-12-16T02:02:30Z"
    rng.shuffle(after)
    return to_csv(before), to_csv(after)


def _compare_api(body):
    if body.get("sample"):
        return compare(*sample())
    b, a = body.get("before"), body.get("after")
    if not isinstance(b, str) or not isinstance(a, str):
        raise ValueError("Send both snapshots (before and after) as text.")
    return compare(b, a)


def _sample_api(body):
    b, a = sample()
    return {"before": b, "after": a}


API = {"compare": _compare_api, "sample": _sample_api}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Snapshot folders and compare snapshots.")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("snapshot", help="Fingerprint a folder (read-only) and print CSV.")
    s.add_argument("folder")
    c = sub.add_parser("compare", help="Compare two snapshots.")
    c.add_argument("before")
    c.add_argument("after")
    c.add_argument("--json", action="store_true")
    sub.add_parser("sample", help="Compare the made-up sample snapshots.")
    args = p.parse_args(argv)
    try:
        if args.cmd == "snapshot":
            sys.stdout.write(to_csv(snapshot(args.folder)))
            return 0
        if args.cmd == "compare":
            r = compare(Path(args.before).read_text(encoding="utf-8"), Path(args.after).read_text(encoding="utf-8"))
        else:
            r = compare(*sample())
            args.json = False
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "json", False):
        print(json.dumps(r, indent=2))
        return 0
    print(f"{r['verdict']['label']}: {r['verdict']['why']}")
    print(", ".join(f"{v} {k}" for k, v in r["counts"].items()))
    for ch in r["changes"][:25]:
        mark = " !" if ch["flags"] else "  "
        print(f"{mark} {ch['kind']:<8} {ch['path']}" + (f"  ({ch['flags'][0]['flag']})" if ch["flags"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
