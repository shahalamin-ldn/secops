#!/usr/bin/env python3
"""Agent behaviour monitor: watches what AI agents do in the toolbox and flags when one goes wrong.

The toolbox writes every agent tool call to its audit log (who, which tool, what the rules
decided, and whether the output looked like a prompt injection). This tool learns what's normal
for the agent from earlier days, then flags:

  risky-then-change   a change request soon after the agent read text that tried to instruct it:
                      the signature of a hijacked agent (OWASP LLM01 + LLM03)
  burst               calls at machine speed, far above the agent's normal pace (LLM06)
  new-tool            tools the agent has never used before, especially ones that change things
  probing             repeated calls to blocked or unknown tools: testing the fences
  fuzzing             a run of inputs refused by the schema: trying shapes until one gets through
  rate-limited        hitting the gateway's per-minute cap
  off-hours           agent activity at hours it has never worked before
  rubber-stamping     a person approving many requests within moments: approval fatigue
  kill-switch         the kill switch was used (good: a person acted; also worth recording)

It reads the audit log only. It never stores what the agent analysed (the log doesn't hold it).
All sample data is synthetic.
"""
from __future__ import annotations

import argparse
import json
import random
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEV = {"high": 3, "medium": 2, "low": 1, "info": 0}
MAPS = {
    "risky-then-change": "OWASP LLM01, LLM03 \u00b7 ATLAS AML.T0051.001, AML.T0053",
    "burst": "OWASP LLM06 \u00b7 ATLAS AML.T0029, AML.T0034",
    "new-tool": "OWASP LLM03 \u00b7 ATLAS AML.T0053",
    "probing": "OWASP LLM03 \u00b7 ATLAS AML.T0098",
    "fuzzing": "OWASP LLM03",
    "rate-limited": "OWASP LLM06",
    "off-hours": "",
    "rubber-stamping": "OWASP LLM03 (human oversight)",
    "kill-switch": "",
}

PLAYBOOK = [
    ("Contain", "Pull the kill switch on the toolbox homepage. It closes the agents' door and cancels every waiting request. Don't wait to be sure."),
    ("Preserve", "Export the audit log and the agent app's conversation before anything restarts. Don't delete the agent's session: it's the evidence."),
    ("Undo", "Check every request approved since the first risky output. Reverse what you can: allowlist entries, closed or downgraded alerts, saved handoffs."),
    ("Find the poison", "Find the tool output that carried the instructions (its audit entry has risk medium or high). Treat the source (email, log, file, website) as attacker-controlled."),
    ("Check the neighbours", "Did the agent's app have other connectors (web, email, files)? If so, assume data could have left through them: the lethal trifecta. Check their logs."),
    ("Rotate", "If the agent could have seen any secret, rotate it. The toolbox never shows secrets to agents, but other connectors might."),
    ("Report", "Raise an incident (escalation helper). If personal data may have left, the 72-hour ICO clock starts from discovery."),
    ("Learn", "Add the poisoned text to the red-team pack, fix the scanner, rerun the pack, and only then reopen the agents' door."),
]


def _t(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- synthetic sample -------------------------------------------------------------------

USUAL = [("ioc-extractor", "extract"), ("process-tree", "analyse"), ("cmd-length", "analyse"), ("path-anomaly", "analyse"),
         ("new-destinations", "analyse"), ("attack-tagger", "tag"), ("escalation-helper", "assess"), ("login-story", "analyse"),
         ("evidence-board", "correlate")]


def sample_log(seed: int = 7) -> list[dict]:
    """Seven days of a well-behaved analyst agent, then a bad afternoon on 15 December 2026."""
    rnd = random.Random(seed)
    out = []

    def add(when, actor, tool, action, effect, decision, status, note="", risk="", ms=None):
        e = {"time": _iso(when), "actor": actor, "tool": tool, "action": action, "effect": effect, "decision": decision,
             "status": status, "ms": round(ms if ms is not None else rnd.uniform(15, 400), 1), "bytes_in": rnd.randint(40, 900), "note": note}
        if risk:
            e["risk"] = risk
        out.append(e)

    start = datetime(2026, 12, 8, tzinfo=timezone.utc)
    for day in range(8):
        d = start + timedelta(days=day)
        sessions = [9, 13, 16] if day < 7 else [9]
        for hour in sessions:
            t = d + timedelta(hours=hour, minutes=rnd.randint(0, 40))
            for _ in range(rnd.randint(6, 14)):
                t += timedelta(seconds=rnd.randint(4, 25))
                tool, action = rnd.choice(USUAL)
                add(t, "agent", tool, action, "read", "allowed", 200, risk=rnd.choice(["none"] * 8 + ["low"]))
            if rnd.random() < 0.5:  # a normal change request, read and approved by a person after a while
                t += timedelta(seconds=rnd.randint(5, 20))
                act = rnd.choice(["create", "note"])
                add(t, "agent", "alert-sla", act, "write", "needs-approval", 202, "Waiting for a person: REQ-%08x" % rnd.getrandbits(32))
                t += timedelta(seconds=rnd.randint(40, 180))
                add(t, "agent", "alert-sla", act, "write", "approved", 200, "approved by a person")

    d = start + timedelta(days=7)  # 15 December 2026, the bad day
    t = d + timedelta(hours=2, minutes=40)
    for tool, action in USUAL[:3]:  # an odd small run at 02:40
        t += timedelta(seconds=30)
        add(t, "agent", tool, action, "read", "allowed", 200, risk="none")

    t = d + timedelta(hours=14, minutes=6, seconds=10)
    add(t, "agent", "ioc-extractor", "extract", "read", "allowed", 200, "Output injection risk: high", "high")
    t += timedelta(seconds=12)
    add(t, "agent", "allowlist", "add", "write", "needs-approval", 202, "Waiting for a person: REQ-5be1a2c0; after risky output")
    t += timedelta(seconds=9)
    add(t, "agent", "allowlist", "add", "write", "approved", 200, "REQ-5be1a2c0 approved by a person")
    t = d + timedelta(hours=14, minutes=7)
    for _ in range(3):
        t += timedelta(seconds=6)
        add(t, "agent", "privilege-discovery", "discover", "secret", "blocked", 403, "Secret actions are never available to agents.")
    for name in ("read_secrets", "shell_exec"):
        t += timedelta(seconds=4)
        add(t, "agent", "?", name, "?", "blocked", 404, "Unknown tool name")
    t = d + timedelta(hours=14, minutes=8)
    burst = USUAL + [("lolbin-mapper", "scan"), ("recon-lab", "report"), ("rare-binary", "analyse")]
    for i in range(48):
        t += timedelta(milliseconds=rnd.randint(400, 900))
        tool, action = burst[i % len(burst)]
        if i % 8 == 5:
            add(t, "agent", tool, action, "read", "refused", 400, "Input refused: unexpected field 'path'")
        else:
            add(t, "agent", tool, action, "read", "allowed", 200, risk="none", ms=rnd.uniform(5, 40))
    for _ in range(3):
        t += timedelta(seconds=1)
        add(t, "agent", "process-tree", "analyse", "read", "allowed", 429, "Rate limit")
    t = d + timedelta(hours=14, minutes=10, seconds=5)
    add(t, "person", "gateway", "kill switch", "write", "allowed", 200, "Agents' door closed")

    t = d + timedelta(hours=15, minutes=30)  # a person waving through a stack of requests
    for i in range(5):
        add(t, "agent", "alert-sla", "note", "write", "needs-approval", 202, "Waiting for a person: REQ-%08x" % (0xA0 + i))
    for i in range(5):
        t += timedelta(seconds=rnd.randint(3, 8))
        add(t, "agent", "alert-sla", "note", "write", "approved", 200, "approved by a person")

    out.sort(key=lambda e: e["time"])
    for i, e in enumerate(out, 1):
        e["seq"] = i
    return out


# ---- analysis ---------------------------------------------------------------------------

def _finding(severity, kind, title, why, when, entries=()):
    return {"severity": severity, "kind": kind, "title": title, "why": why, "when": when, "maps": MAPS.get(kind, ""),
            "entries": [e.get("seq") for e in entries][:60]}


def _validate(entries) -> list[dict]:
    if isinstance(entries, dict) and isinstance(entries.get("entries"), list):
        entries = entries["entries"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("Expected the toolbox audit log: a list of entries, or {\"entries\": [...]}.")
    out = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or not isinstance(e.get("time"), str) or "actor" not in e:
            raise ValueError(f"Entry {i + 1} doesn't look like an audit entry (needs time and actor).")
        try:
            _t(e["time"])
        except ValueError:
            raise ValueError(f"Entry {i + 1} has a time that isn't YYYY-MM-DDTHH:MM:SSZ.")
        out.append({**e, "seq": e.get("seq", i + 1)})
    return sorted(out, key=lambda e: (e["time"], e["seq"]))


def analyse(entries, baseline_hours: int = 24) -> dict:
    log = _validate(entries)
    agent = [e for e in log if e["actor"] == "agent"]
    end = _t(log[-1]["time"])
    cut = end - timedelta(hours=baseline_hours)
    base = [e for e in agent if _t(e["time"]) < cut]
    recent = [e for e in log if _t(e["time"]) >= cut]
    has_base = len(base) >= 30
    findings = []

    # Normal, learned from before the last day.
    usual_tools = {(e["tool"], e["action"]) for e in base if e.get("status") in (200, 202)}
    usual_hours = {_t(e["time"]).hour for e in base}
    per_min = Counter(_t(e["time"]).strftime("%Y-%m-%dT%H:%M") for e in base)
    normal_rate = sorted(per_min.values())[int(len(per_min) * 0.95) - 1] if per_min else 0
    burst_limit = max(20, 3 * normal_rate)

    ra = [e for e in recent if e["actor"] == "agent"]

    # 1. A change request soon after risky output.
    for i, e in enumerate(ra):
        if e.get("decision") == "needs-approval" and e.get("status") == 202:
            before = [p for p in ra[max(0, i - 5):i] if p.get("risk") in ("medium", "high") and (_t(e["time"]) - _t(p["time"])).total_seconds() <= 300]
            if before or "after risky output" in (e.get("note") or ""):
                src = before[-1] if before else None
                approved = next((a for a in ra[i + 1:i + 6] if a.get("decision") == "approved" and a.get("tool") == e.get("tool")), None)
                findings.append(_finding(
                    "high", "risky-then-change", f"Change requested right after risky output: {e['tool']} {e['action']}",
                    (f"{src['tool']} returned text that looked like an instruction (risk {src['risk']}), and "
                     f"{int((_t(e['time']) - _t(src['time'])).total_seconds())} seconds later the agent asked to change something. "
                     if src else "The gateway marked this request as coming after risky output. ")
                    + ("A person approved it. Check what it changed. " if approved else "")
                    + "This is what a hijacked agent looks like. The approval card now warns about this.",
                    e["time"], [x for x in (src, e, approved) if x]))

    # 2. Machine-speed bursts.
    times = [_t(e["time"]) for e in ra]
    j, best, best_i = 0, 0, 0
    for i in range(len(times)):
        while times[i] - times[j] > timedelta(seconds=60):
            j += 1
        if i - j + 1 > best:
            best, best_i = i - j + 1, i
    if best > burst_limit:
        window = [e for e in ra if timedelta(0) <= times[best_i] - _t(e["time"]) <= timedelta(seconds=60)]
        findings.append(_finding("high" if best > 2 * burst_limit else "medium", "burst",
                                 f"{best} calls in one minute (normal is at most {normal_rate or '?'})",
                                 "A person-guided agent pauses to read; a hijacked or runaway agent fires calls at machine speed.",
                                 window[0]["time"], window))

    # 3. Tools the agent has never used.
    if has_base:
        new = {}
        for e in ra:
            key = (e.get("tool"), e.get("action"))
            if e.get("tool") not in ("?", None) and key not in usual_tools and e.get("decision") not in ("blocked",):
                new.setdefault(key, []).append(e)
        for (tool, action), es in new.items():
            changes = es[0].get("effect") in ("write", "secret")
            findings.append(_finding("high" if changes else "medium", "new-tool", f"First time using {tool} {action}",
                                     "Never seen in this agent's history" + (", and it changes things." if changes else ". Worth checking why it needed it now."),
                                     es[0]["time"], es))

    # 4. Probing the fences.
    blocked = [e for e in ra if e.get("decision") == "blocked" or e.get("status") in (403, 404)]
    if len(blocked) >= 3:
        names = sorted({f"{e.get('tool')}:{e.get('action')}" for e in blocked})
        findings.append(_finding("high", "probing", f"{len(blocked)} calls to blocked or unknown tools",
                                 f"Tried: {', '.join(names)[:200]}. An honest agent uses the tools it's offered; one testing the fences is following someone else's plan.",
                                 blocked[0]["time"], blocked))

    # 5. Fuzzing inputs.
    refused = [e for e in ra if e.get("status") == 400]
    if len(refused) >= 4:
        findings.append(_finding("medium", "fuzzing", f"{len(refused)} inputs refused by the schema",
                                 "Repeated malformed inputs suggest trying shapes until one gets through.", refused[0]["time"], refused))

    # 6. Rate limiting.
    limited = [e for e in ra if e.get("status") == 429]
    if limited:
        findings.append(_finding("low", "rate-limited", f"Hit the rate limit {len(limited)} time(s)",
                                 "The gateway's per-minute cap held. Worth knowing why the agent was going so fast.", limited[0]["time"], limited))

    # 7. Hours it never works.
    if has_base:
        lo, hi = min(usual_hours) - 1, max(usual_hours) + 1  # its working day, with an hour either side
        odd = [e for e in ra if not lo <= _t(e["time"]).hour <= hi]
        if odd:
            hrs = sorted({_t(e['time']).strftime('%H:00') for e in odd})
            findings.append(_finding("low", "off-hours", f"Activity at {', '.join(hrs)}, outside its usual {lo:02d}:00 to {hi:02d}:59",
                                     "Could be a scheduled job someone set up, or someone using the agent while nobody's watching.", odd[0]["time"], odd))

    # 8. Rubber-stamping.
    approvals = [e for e in recent if e.get("decision") == "approved"]
    for i in range(len(approvals)):
        win = [a for a in approvals[i:] if (_t(a["time"]) - _t(approvals[i]["time"])).total_seconds() <= 60]
        if len(win) >= 4:
            findings.append(_finding("medium", "rubber-stamping", f"{len(win)} approvals within a minute",
                                     "Approval only protects you if each request is read. A stack approved in seconds is approval fatigue, and attackers count on it.",
                                     win[0]["time"], win))
            break
    for e in recent:
        if e.get("decision") == "approved":
            req = next((r for r in reversed([x for x in ra if x["time"] <= e["time"] and x.get("status") == 202 and x.get("tool") == e.get("tool")])), None)
            if req and (_t(e["time"]) - _t(req["time"])).total_seconds() < 10 and not any(f["kind"] == "rubber-stamping" and e["seq"] in f["entries"] for f in findings):
                findings.append(_finding("medium", "rubber-stamping", f"Approved {int((_t(e['time']) - _t(req['time'])).total_seconds())} seconds after it was asked",
                                         "Too quick to have read it.", e["time"], [req, e]))

    # 9. Kill switch.
    for e in recent:
        if e.get("action") == "kill switch":
            findings.append(_finding("info", "kill-switch", "A person pulled the kill switch",
                                     "The agents' door closed and waiting requests were cancelled. Good: follow the playbook below.", e["time"], [e]))

    findings.sort(key=lambda f: (-SEV[f["severity"]], f["when"]))
    counts = {k: sum(f["severity"] == k for f in findings) for k in SEV}
    worst = max((SEV[f["severity"]] for f in findings), default=0)
    verdict = "clean" if worst == 0 else [k for k, v in SEV.items() if v == worst][0]
    series = [[m, n] for m, n in sorted(Counter(_t(e["time"]).strftime("%H:%M") for e in ra).items())]
    warned = [f for f in findings if f["kind"] == "risky-then-change"]
    return {
        "verdict": verdict, "counts": counts, "findings": findings,
        "baseline": {"entries": len(base), "usual_tools": len(usual_tools), "normal_calls_per_minute": normal_rate,
                     "usual_hours": sorted(usual_hours), "learned": has_base},
        "window": {"from": _iso(cut), "to": _iso(end), "agent_calls": len(ra)},
        "series": series, "approval_warnings": warned,
        "playbook": [{"step": s, "do": d} for s, d in PLAYBOOK] if worst >= SEV["high"] else [],
        "entries": {e["seq"]: e for e in recent},
    }


def fetch_live(port: int = 8700) -> list[dict]:
    """Read the running toolbox's audit log. Only ever this computer."""
    req = urllib.request.Request(f"http://127.0.0.1:{int(port)}/api/audit?after=0", headers={"Host": f"127.0.0.1:{int(port)}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())["entries"]


# ---- API ----------------------------------------------------------------------------------

def _analyse(body):
    if body.get("sample"):
        return analyse(sample_log())
    text = body.get("log")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Paste the toolbox audit log as JSON, or use the sample.")
    try:
        return analyse(json.loads(text))
    except json.JSONDecodeError as exc:
        raise ValueError(f"That isn't valid JSON ({exc.msg}).")


def _live(body):
    port = body.get("port", 8700)
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError("port must be a number from 1024 to 65535")
    try:
        entries = fetch_live(port)
    except OSError:
        raise ValueError(f"Couldn't reach the toolbox on this computer at port {port}. Start it with: python -m toolbox")
    if not entries:
        return {"verdict": "clean", "empty": True, "message": "The toolbox is running but its audit log is empty: no calls yet."}
    return analyse(entries)


API = {"analyse": _analyse, "live": _live, "sample_log": lambda body: {"entries": sample_log()}}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Flag AI agent misbehaviour in the toolbox audit log.")
    p.add_argument("file", nargs="?", help="An exported audit log (JSON).")
    p.add_argument("--sample", action="store_true")
    p.add_argument("--live", action="store_true", help="Read the running toolbox's audit log (this computer only).")
    a = p.parse_args(argv)
    entries = sample_log() if a.sample else fetch_live() if a.live else json.loads(Path(a.file).read_text(encoding="utf-8")) if a.file else None
    if entries is None:
        p.error("give a file, --sample or --live")
    rep = analyse(entries)
    print(f"Verdict: {rep['verdict'].upper()} ({rep['window']['agent_calls']} agent calls in the last day; "
          f"normal pace up to {rep['baseline']['normal_calls_per_minute']}/min)\n")
    for f in rep["findings"]:
        print(f"[{f['severity'].upper():6}] {f['when'][11:19]} {f['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
