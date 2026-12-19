#!/usr/bin/env python3
"""Service restart frequency monitor: which background services keep falling over, and
which security services were switched off?

For each machine and service it counts stops and starts per day, learns the normal from
history, and flags today's counts that are far above it, or bursts of restarts in a short
time. Restarts that happen across much of the fleet in the same hour (patch night) are
treated as maintenance. Security services (EDR, Sysmon, log forwarding, backup, antivirus,
the AI gateway's guardrails) are held to a higher bar: one stop that isn't followed by a
start within 10 minutes is flagged.

Built on one assumption: attackers routinely use AI agents, and an agent will happily stop
a security service over and over until it stays down. The sample also has an AI gateway
service crash-looping: every restart is a window where prompts may pass unfiltered.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import random
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

SECURITY = re.compile(r"edr|sysmon|defender|antivirus|av-|log.?forward|winlogbeat|splunk|backup|guardrail|ai.?gateway|wazuh|osquery|sense", re.I)
STOPS = {"stopped", "stop", "crashed", "terminated", "killed"}
STARTS = {"started", "start", "running"}
BURST = 5               # stops within BURST_MIN minutes
BURST_MIN = 30
LEFT_DOWN_MIN = 10
FLEET_SHARE = 0.3       # this share of machines restarting a service in one hour = maintenance


def _t(s):
    t = datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def parse(text: str) -> list[dict]:
    text = (text or "").lstrip("\ufeff")
    if not text.strip():
        raise ValueError("No events given.")
    try:
        raw = json.loads(text) if text.lstrip().startswith("[") else list(csv.DictReader(io.StringIO(text)))
    except ValueError:
        raise ValueError("That looks like JSON but doesn't parse.")
    if not isinstance(raw, list) or len(raw) > 500_000:
        raise ValueError("Events must be a list (up to 500,000).")
    out = []
    for n, r in enumerate(raw, 1):
        if not isinstance(r, dict):
            raise ValueError(f"Event {n} isn't an object.")
        low = {str(k).strip().lower(): ("" if v is None else str(v).strip()) for k, v in r.items()}
        try:
            t = _t(low.get("time") or low.get("timestamp", ""))
        except ValueError:
            raise ValueError(f"Event {n}: can't read the time.")
        ev = (low.get("event") or low.get("state") or "").lower()
        if not low.get("host") or not low.get("service") or ev not in STOPS | STARTS:
            raise ValueError(f"Event {n} needs a host, a service and an event (stopped or started).")
        out.append({"time": t, "host": low["host"], "service": low["service"], "stop": ev in STOPS, "detail": low.get("detail", "")[:200], "account": low.get("account", "")})
    out.sort(key=lambda e: e["time"])
    return out


def analyse(events: list[dict]) -> dict:
    if not events:
        raise ValueError("No events given.")
    end = events[-1]["time"]
    today = datetime(end.year, end.month, end.day, tzinfo=timezone.utc)
    days = sorted({e["time"].date() for e in events})
    hosts = {e["host"] for e in events}
    # maintenance: a service stopping on many machines in the same hour
    hour_hosts = defaultdict(set)
    for e in events:
        if e["stop"]:
            hour_hosts[(e["service"].lower(), e["time"].replace(minute=0, second=0))].add(e["host"])
    maintenance = {k for k, v in hour_hosts.items() if len(v) >= max(3, FLEET_SHARE * len(hosts))}
    pairs = defaultdict(list)
    for e in events:
        pairs[(e["host"], e["service"])].append(e)
    findings, maint_count = [], 0
    for (host, svc), es in pairs.items():
        stops = [e for e in es if e["stop"] and (svc.lower(), e["time"].replace(minute=0, second=0)) not in maintenance]
        maint_count += sum(1 for e in es if e["stop"]) - len(stops)
        per_day = Counter(e["time"].date() for e in stops)
        series = [per_day.get(d, 0) for d in days]
        history = series[:-1] if len(series) > 1 else [0]
        base = statistics.median(history) if history else 0
        hist_max = max(history) if history else 0
        n_today = per_day.get(today.date(), 0)
        why, score = [], 0
        security = bool(SECURITY.search(svc))
        if n_today > max(3, 5 * base, 2 * hist_max):
            why.append(f"Stopped {n_today} times today; usually {base:g} a day, and never more than {hist_max} before.")
            score += 40
        recent = [e for e in stops if e["time"] >= today]
        burst = max((sum(1 for f in recent if timedelta(0) <= f["time"] - e["time"] <= timedelta(minutes=BURST_MIN)) for e in recent), default=0)
        if burst >= BURST:
            why.append(f"{burst} stops within {BURST_MIN} minutes: a crash loop, or someone (or something) stopping it repeatedly.")
            score += 20
        left_down = []
        for i, e in enumerate(es):
            if e["stop"] and e["time"] >= today:
                nxt = next((f for f in es[i + 1:] if not f["stop"]), None)
                if nxt is None or nxt["time"] - e["time"] > timedelta(minutes=LEFT_DOWN_MIN):
                    left_down.append(e)
        accounts = sorted({e["account"] for e in recent if e["account"] and e["account"].lower() not in ("system", "local system")})
        if security and recent and (left_down or accounts or why):
            why.append(f"{svc} is a security service. While it's down, attacks go unseen.")
            score += 25
            if left_down:
                why.append(f"Stopped at {left_down[-1]['time']:%H:%M} and not started again within {LEFT_DOWN_MIN} minutes.")
                score += 25
            if accounts:
                why.append(f"Stopped by {', '.join(accounts)}, a person's or a service account, not the system itself.")
                score += 10
        if "gateway" in svc.lower() or "guardrail" in svc.lower():
            if recent:
                why.append("This service filters what goes to and from AI models. Each restart is a window where prompts may pass unchecked.")
        if not why:
            continue
        if not security and "gateway" not in svc.lower():
            why.append("Not a security service: more likely a fault than an attack, but a service that keeps crashing is worth fixing.")
            score = min(score, 50)
        score = min(100, score)
        details = sorted({e["detail"] for e in recent if e["detail"]})
        findings.append({"score": score, "tone": "bad" if score >= 60 else "warn", "title": f"{svc} on {host}", "subtitle": f"{n_today} stop(s) today",
                         "why": why, "series": series, "series_labels": [d.isoformat() for d in days],
                         "fields": [["Machine", host], ["Service", svc], ["Stops today", n_today], ["Usual per day", f"{base:g}"], ["Details", "; ".join(details)[:300]]],
                         "technique": "T1685 Disable or modify tools (formerly T1562.001)" if security else "T1489 Service stop" if n_today else ""})
    findings.sort(key=lambda f: (-f["score"], f["title"]))
    return {
        "summary": f"{len(events):,} service events on {len(hosts)} machines over {len(days)} day(s); today is {today:%Y-%m-%d}.",
        "verdict": {"level": "bad" if any(f["score"] >= 60 for f in findings) else "warn" if findings else "good",
                    "label": f"{len(findings)} service(s) misbehaving" if findings else "Services are behaving",
                    "why": "Far more restarts than normal, crash loops, or security services stopped."},
        "tiles": [[len(findings), "services flagged", "bad" if findings else "good"], [sum(1 for f in findings if "security service" in " ".join(f["why"])), "security services stopped", "bad"],
                  [maint_count, "stops on patch nights (ignored)", "dim"]],
        "notes": [f"{len(maintenance)} fleet-wide restart hour(s) treated as maintenance (a service stopping on {FLEET_SHARE:.0%}+ of machines in the same hour)."] if maintenance else [],
        "findings": findings, "findings_title": "Restarting too much, or switched off",
    }


def sample_csv() -> str:
    rng = random.Random(9)
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    hosts = [f"ws-{n:02d}" for n in range(1, 27)] + ["fin-laptop-07", "fs-02", "dc-01", "app-chat-01"]
    services = ["Spooler", "wuauserv", "BITS", "W32Time", "EDRAgent", "Sysmon", "BackupAgent"]
    rows = []

    def add(t, host, svc, ev, detail="", account="SYSTEM"):
        rows.append([t.strftime("%Y-%m-%dT%H:%M:%SZ"), host, svc, ev, detail, account])

    for d in range(15):
        day = start + timedelta(days=d)
        for h in hosts:
            for svc in services:
                if rng.random() < 0.06:
                    t = day + timedelta(hours=rng.randint(0, 23), minutes=rng.randint(0, 59))
                    add(t, h, svc, "stopped", "service ended unexpectedly")
                    add(t + timedelta(seconds=rng.randint(5, 60)), h, svc, "started")
        if day.weekday() == 1:  # patch night: Tuesday 03:00, everywhere
            for h in hosts:
                for svc in ("wuauserv", "BITS", "EDRAgent"):
                    t = day + timedelta(hours=3, minutes=rng.randint(0, 40))
                    add(t, h, svc, "stopped", "update installed")
                    add(t + timedelta(minutes=2), h, svc, "started")
        for n in range(rng.randint(0, 2)):  # the AI gateway restarts occasionally
            t = day + timedelta(hours=rng.randint(0, 23))
            add(t, "app-chat-01", "AIGateway-Guardrails", "stopped", "config reload")
            add(t + timedelta(seconds=10), "app-chat-01", "AIGateway-Guardrails", "started")
    today = start + timedelta(days=14)
    for n in range(9):  # someone keeps stopping the EDR agent until it stays down
        t = today + timedelta(hours=14, minutes=2 + n * 2)
        add(t, "fin-laptop-07", "EDRAgent", "stopped", "stopped by request", "j.marsh")
        if n < 8:
            add(t + timedelta(seconds=20), "fin-laptop-07", "EDRAgent", "started", "watchdog restart")
    add(today + timedelta(hours=14, minutes=25), "fin-laptop-07", "BackupAgent", "stopped", "stopped by request", "j.marsh")
    add(today + timedelta(hours=1, minutes=58), "dc-01", "Sysmon", "stopped", "stopped by request", "svc-backup")
    for n in range(12):  # the print spooler crash-loops on a file server: noisy, not evil
        t = today + timedelta(hours=9, minutes=n * 4)
        add(t, "fs-02", "Spooler", "stopped", "faulting module: vendor print driver")
        add(t + timedelta(seconds=30), "fs-02", "Spooler", "started")
    for n in range(18):  # the AI guardrails crash-loop after a bad config push
        t = today + timedelta(hours=10, minutes=n * 5)
        add(t, "app-chat-01", "AIGateway-Guardrails", "crashed", "policy file failed to load")
        add(t + timedelta(seconds=40), "app-chat-01", "AIGateway-Guardrails", "started")
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "host", "service", "event", "detail", "account"])
    w.writerows(sorted(rows))
    return out.getvalue()


def _api(body):
    if body.get("sample"):
        return analyse(parse(sample_csv()))
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Send service events as text (CSV or JSON).")
    return analyse(parse(t))


API = {"analyse": _api}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Flag services restarting more than normal, or switched off.")
    p.add_argument("file", nargs="?")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        r = analyse(parse(Path(a.file).read_text(encoding="utf-8") if a.file else sample_csv()))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2, default=str))
        return 0
    print(r["summary"])
    for f in r["findings"]:
        print(f"{f['score']:>3} {f['title']}: " + " ".join(f["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
