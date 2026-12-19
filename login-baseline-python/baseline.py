#!/usr/bin/env python3
"""Baseline login behaviour profiler: learn each person's normal, then score new sign-ins
against it.

For every account it learns the hours and days they usually sign in, the places, networks,
devices and apps they use, and how many sign-ins a day is normal. A new sign-in is scored
on every way it differs, with the reasons listed. What's normal is personal: a night-shift
worker at 23:00 is fine, the 9-to-5 accountant at 03:00 is not.

Built on one assumption: attackers routinely use AI agents, and an agent can be told to
sign in at the victim's usual hour. So no single signal is trusted on its own (the right
hour from a new network and a new device still scores high), scripted clients are called
out, and sign-ins that are too regular (the same minute every day) are flagged as
automation, which is fine for a service account and odd for a person.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LEARNING_MIN = 10       # sign-ins needed before a profile is trusted
BANDS = [(60, "high"), (30, "medium"), (1, "low"), (0, "normal")]


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_story = _load(REPO / "login-story-python" / "story.py", "secops_baseline_story")  # shared CSV/JSON reader
parse, net, SCRIPTY = _story.parse, _story._net, _story.SCRIPTY_AGENTS


def _family(agent: str) -> str:
    a = (agent or "").lower()
    if SCRIPTY.search(a):
        return "script"
    for name in ("edge", "chrome", "firefox", "safari", "outlook", "teams", "okhttp", "ios", "android"):
        if name in a:
            return name
    return a.split("/")[0][:20] or "unknown"


def learn(rows: list[dict]) -> dict:
    ok = [r for r in rows if r["ok"] and r["event"] in _story.SIGNIN_EVENTS]
    hours = Counter(r["time"].hour for r in ok)
    days = Counter(r["time"].strftime("%a") for r in ok)
    per_day = Counter(r["time"].date() for r in ok)
    minutes = [r["time"].hour * 60 + r["time"].minute + r["time"].second / 60 for r in ok]
    regular = len(ok) >= 5 and len(per_day) >= 5 and statistics.pstdev([m % 60 for m in minutes]) < 1.0
    return {
        "signins": len(ok), "learning": len(ok) < LEARNING_MIN,
        "hours": [hours.get(h, 0) for h in range(24)], "days": dict(days),
        "locations": dict(Counter(r["location"] for r in ok if r["location"])),
        "networks": dict(Counter(net(r["ip"]) for r in ok if r["ip"])),
        "devices": dict(Counter(r["device"] for r in ok if r["device"])),
        "apps": dict(Counter(_family(r["agent"]) for r in ok if r["agent"])),
        "max_per_day": max(per_day.values()) if per_day else 0,
        "regular": regular,
    }


def _hour_share(p, hour) -> float:
    """How often this person signs in within an hour either side, as a share of all sign-ins."""
    total = sum(p["hours"]) or 1
    return sum(p["hours"][(hour + d) % 24] for d in (-1, 0, 1)) / total


def score(r: dict, p: dict, today_count: int, known: set[str]) -> dict:
    why = []

    def add(pts, text):
        why.append({"points": pts, "why": text})

    share = _hour_share(p, r["time"].hour)
    if share == 0:
        add(30, f"never signs in around {r['time']:%H}:00")
    elif share < 0.05:
        add(15, f"rarely signs in around {r['time']:%H}:00 ({share:.0%} of sign-ins)")
    if p["days"] and r["time"].strftime("%a") not in p["days"]:
        add(10, f"never signs in on a {r['time']:%A}")
    trusted = r["ip"] in known
    if r["location"] and p["locations"] and r["location"] not in p["locations"] and not trusted:
        add(25, f"new place: {r['location']}")
    if r["ip"] and p["networks"] and net(r["ip"]) not in p["networks"] and not trusted:
        add(15, f"new network: {r['ip']}")
    if r["device"] and p["devices"] and r["device"] not in p["devices"]:
        add(20, f"new device: {r['device']}")
    fam = _family(r["agent"])
    if fam == "script" and "script" not in p["apps"]:
        add(20, "signed in with a script, not a browser or app")
    elif r["agent"] and p["apps"] and fam not in p["apps"]:
        add(10, f"new app or browser: {fam}")
    if p["max_per_day"] and today_count > max(3, 3 * p["max_per_day"]):
        add(15, f"{today_count} sign-ins today; the most before was {p['max_per_day']}")
    if p["regular"]:
        if not _on_schedule(r, p):
            add(20, "this account normally signs in like clockwork, and this one is off schedule")
    total = min(100, sum(x["points"] for x in why))
    if p["learning"]:
        total = round(total / 2)
        why.append({"points": 0, "why": f"still learning: only {p['signins']} sign-ins to compare with, so scores are halved"})
    # multiple signals at once is what matters when an attacker copies the usual hour
    signals = sum(1 for x in why if x["points"] >= 15)
    band = next(b for floor, b in BANDS if total >= floor)
    return {"time": r["time"].strftime("%Y-%m-%d %H:%M:%S"), "user": r["user"], "ip": r["ip"], "location": _story.defang(r["location"]),
            "device": _story.defang(r["device"]), "score": total, "band": band, "why": why, "signals": signals, "row": r["row"],
            "copycat": share >= 0.05 and signals >= 2}


def _on_schedule(r, p) -> bool:
    return p.get("_minute") is None or abs((r["time"].minute + r["time"].second / 60) - p["_minute"]) < 2


def profile(text: str, test_from: str | None = None, known: list | None = None) -> dict:
    rows = parse(text)
    if test_from:
        cut = _story._time(test_from)
    else:  # default: the last day is "today", everything before is history
        last = rows[-1]["time"]
        cut = datetime(last.year, last.month, last.day, tzinfo=timezone.utc)
    train = [r for r in rows if r["time"] < cut]
    test = [r for r in rows if r["time"] >= cut]
    if not train:
        raise ValueError("No history before the test period to learn from.")
    known_ips = {str(k.get("ip") if isinstance(k, dict) else k) for k in (known or [])}
    by_user = defaultdict(list)
    for r in train:
        by_user[r["user"]].append(r)
    profiles = {}
    for u, rs in by_user.items():
        p = learn(rs)
        if p["regular"]:
            ok = [r for r in rs if r["ok"]]
            p["_minute"] = statistics.median(r["time"].minute + r["time"].second / 60 for r in ok)
        profiles[u] = p
    results, counts = [], Counter()
    for r in test:
        if not (r["ok"] and r["event"] in _story.SIGNIN_EVENTS):
            continue
        counts[(r["user"], r["time"].date())] += 1
        p = profiles.get(r["user"])
        if p is None:
            results.append({"time": r["time"].strftime("%Y-%m-%d %H:%M:%S"), "user": r["user"], "ip": r["ip"], "location": _story.defang(r["location"]),
                            "device": _story.defang(r["device"]), "score": 40, "band": "medium", "signals": 1, "row": r["row"], "copycat": False,
                            "why": [{"points": 40, "why": "no history at all for this account: new, or never seen signing in before"}]})
            continue
        results.append(score(r, p, counts[(r["user"], r["time"].date())], known_ips))
    results.sort(key=lambda x: (-x["score"], x["time"]))
    for p in profiles.values():
        p.pop("_minute", None)
    return {"history": {"from": train[0]["time"].strftime("%Y-%m-%d"), "to": train[-1]["time"].strftime("%Y-%m-%d"), "rows": len(train)},
            "test_from": cut.strftime("%Y-%m-%d %H:%M"), "profiles": profiles, "results": results,
            "bands": dict(Counter(x["band"] for x in results))}


def sample_csv() -> str:
    """Four weeks of made-up routines, then a test day."""
    import csv
    import io
    import random
    rng = random.Random(7)
    start = datetime(2026, 11, 16, tzinfo=timezone.utc)  # a Monday
    edge, iphone = "Mozilla/5.0 (Windows NT 10.0) Edge/131", "Outlook-iOS/4.2"
    people = {
        "a.khan": dict(hours=(8, 17), days=range(5), loc="London", ip="198.51.100.11", dev="LT-1101", agent=edge),
        "m.osei": dict(hours=(21, 23), days=range(7), loc="Leeds", ip="198.51.100.12", dev="LT-1102", agent=edge),   # night shift
        "r.patel": dict(hours=(7, 19), days=range(5), loc=None, ip=None, dev="LT-1103", agent=iphone),               # travels
        "d.kim": dict(hours=(10, 22), days=range(7), loc="London", ip="198.51.100.14", dev="LT-1104", agent=edge),    # developer
        "e.lopez": dict(hours=(9, 9), days=range(5), loc="Bristol", ip="198.51.100.15", dev="LT-1105", agent=edge),
    }
    travel = [("London", "198.51.100.21"), ("Manchester", "203.0.113.31"), ("Dublin", "203.0.113.32")]
    rows = []

    def add(t, user, ip, loc, dev, agent, result="success"):
        rows.append([t.strftime("%Y-%m-%dT%H:%M:%SZ"), user, "signin", result, ip, loc, "passed", dev, agent])

    for d in range(28):
        day = start + timedelta(days=d)
        for u, c in people.items():
            if day.weekday() not in c["days"]:
                continue
            for _ in range(rng.randint(1, 3)):
                t = day + timedelta(hours=rng.randint(*c["hours"]), minutes=rng.randint(0, 59))
                loc, ip = (c["loc"], c["ip"]) if c["loc"] else travel[rng.randrange(3)]
                add(t, u, ip, loc, c["dev"], c["agent"])
        for hr in range(24):  # a service account that signs in on the hour, every hour
            add(day + timedelta(hours=hr, seconds=5), "svc-sync", "10.20.0.40", "Datacentre", "SYNC-01", "python-requests/2.32")
    new = start + timedelta(days=24)
    for n in range(4):
        add(new + timedelta(days=n, hours=9, minutes=10), "j.new", "198.51.100.16", "London", "LT-1199", edge)
    today = start + timedelta(days=28)  # Monday 14 December
    add(today + timedelta(hours=9, minutes=12), "a.khan", "198.51.100.11", "London", "LT-1101", edge)              # normal
    add(today + timedelta(hours=3, minutes=10), "a.khan", "203.0.113.70", "London", "LT-1101", edge)               # 3am, new network
    add(today + timedelta(hours=22, minutes=40), "m.osei", "198.51.100.12", "Leeds", "LT-1102", edge)              # normal for them
    add(today + timedelta(hours=11, minutes=3), "r.patel", "203.0.113.32", "Dublin", "LT-1103", iphone)             # normal travel
    add(today + timedelta(hours=3, minutes=2), "d.kim", "203.0.113.90", "Singapore", "DESKTOP-9X1", "python-requests/2.32")
    add(today + timedelta(hours=9, minutes=31), "e.lopez", "203.0.113.91", "Bristol", "DESKTOP-4T7", edge)          # copies the hour
    add(today + timedelta(hours=14, minutes=37, seconds=12), "svc-sync", "203.0.113.92", "Unknown", "SYNC-01", "python-requests/2.32")
    for hr in range(24):
        add(today + timedelta(hours=hr, seconds=5), "svc-sync", "10.20.0.40", "Datacentre", "SYNC-01", "python-requests/2.32")
    add(today + timedelta(hours=9, minutes=15), "j.new", "198.51.100.16", "London", "LT-1199", edge)
    add(today + timedelta(hours=16, minutes=20), "c.contractor", "203.0.113.93", "Lagos", "PC-7781", edge)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "user", "event", "result", "ip", "location", "mfa", "device", "user_agent"])
    w.writerows(sorted(rows))
    return out.getvalue()


def _api(body):
    if body.get("sample"):
        return profile(sample_csv())
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Send sign-in records as text (CSV or JSON).")
    tf = body.get("test_from")
    if tf is not None and not isinstance(tf, str):
        raise ValueError("test_from must be a date like 2026-12-14")
    return profile(t, tf or None)


API = {"profile": _api, "sample_csv": lambda body: {"csv": sample_csv()}}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Learn sign-in baselines and score new sign-ins.")
    p.add_argument("file", nargs="?")
    p.add_argument("--test-from", help="Score sign-ins from this date on (default: the last day).")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        r = profile(Path(a.file).read_text(encoding="utf-8") if a.file else sample_csv(), a.test_from)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    for x in r["results"]:
        if x["score"]:
            print(f"{x['score']:>3} {x['band']:<7} {x['time']} {x['user']:<14} " + "; ".join(w["why"] for w in x["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
