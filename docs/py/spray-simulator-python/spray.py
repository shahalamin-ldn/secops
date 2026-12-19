#!/usr/bin/env python3
"""Password spray simulator: a practice burglar trying common passwords on a fake front
door, to test the alarms.

Everything happens in memory. The "login service" is a Python object with 40 made-up
accounts, a lockout rule and MFA; the attacks are simulated time, not real requests; and
nothing ever touches a network. The output is an ordinary sign-in log, so it can also be
fed to the login story builder and the login baseline profiler.

Four attack styles:
  burst        every account, two passwords, in three minutes, from one address
  rotating     the same, but spread across 37 addresses (a residential proxy)
  low-and-slow one guess per account every couple of hours, over three days
  ai-adaptive  what an AI agent does: guesses built from the company name and season,
               backs off when it sees lockouts, works office hours, and signs in from the
               victim's own city with a normal browser
Six detections are then scored on each: per-address failure counts, account lockouts, the
login story builder's spray-campaign check, a company-wide daily failure rate, a per-account
daily distinct-failure check, and the login baseline profiler on any successful sign-in.

Built on one assumption: attackers routinely use AI agents. The point of the exercise is to
see which alarms an adaptive, patient attacker walks straight past.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import io
import json
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


story = _load(REPO / "login-story-python" / "story.py", "secops_spray_story")
baseline = _load(REPO / "login-baseline-python" / "baseline.py", "secops_spray_baseline")

START = datetime(2026, 11, 23, tzinfo=timezone.utc)  # two weeks of normal sign-ins, then the attacks
ATTACK_DAY = START + timedelta(days=14)
EDGE = "Mozilla/5.0 (Windows NT 10.0) Edge/131"
RECENT_DAYS = 7  # the detections compare the last week with everything before it
LOCK_AFTER, LOCK_WINDOW, LOCK_FOR = 5, timedelta(minutes=15), timedelta(minutes=30)


def _h(pw: str) -> str:
    return hashlib.sha256(("lab-salt:" + pw).encode()).hexdigest()


class FakeService:
    """A pretend login service. It only exists in memory and only knows made-up accounts."""

    def __init__(self, seed=1):
        rng = random.Random(seed)
        self.users = {}
        names = [f"u{n:02d}" for n in range(1, 35)] + ["hr-manager", "j.okafor", "k.lee", "user05", "svc-reporting", "a.khan"]
        weak = {"u07": "Winter2026!", "u19": "Winter2026!", "user05": "Welcome1", "j.okafor": "ExampleLtd2026!", "svc-reporting": "Winter2026!"}
        for n, u in enumerate(names):
            self.users[u] = {"hash": _h(weak.get(u) or f"strong-{rng.random()}"), "mfa": u != "svc-reporting", "city": "London" if n % 3 else "Leeds",
                             "ip": f"198.51.100.{20 + n}", "device": f"LT-{2000 + n}", "fails": [], "locked_until": None}
        self.log = []

    def attempt(self, t: datetime, user: str, password: str, ip: str, city: str, agent: str, device: str = "") -> str:
        u = self.users.get(user)
        if u is None:
            result = "failure"
        elif u["locked_until"] and t < u["locked_until"]:
            result = "locked"
        elif _h(password) == u["hash"]:
            result = "mfa_denied" if u["mfa"] else "success"
            u["fails"] = []
        else:
            u["fails"] = [f for f in u["fails"] if t - f < LOCK_WINDOW] + [t]
            result = "failure"
            if len(u["fails"]) >= LOCK_AFTER:
                u["locked_until"] = t + LOCK_FOR
                result = "locked"
        self.log.append({"time": t, "user": user, "result": result, "ip": ip, "location": city, "device": device, "agent": agent, "attack": True})
        return result

    def normal_day(self, day: datetime, rng: random.Random):
        for user, u in self.users.items():
            if day.weekday() >= 5 and user != "svc-reporting":
                continue
            if user == "svc-reporting":
                for hr in range(0, 24, 6):
                    self.log.append({"time": day + timedelta(hours=hr, minutes=1), "user": user, "result": "success", "ip": "10.20.0.41", "location": "Datacentre",
                                     "device": "REPORT-01", "agent": "python-requests/2.32", "attack": False})
                continue
            if rng.random() < 0.08:  # a typo first
                self.log.append({"time": day + timedelta(hours=8, minutes=rng.randint(30, 59)), "user": user, "result": "failure", "ip": u["ip"], "location": u["city"],
                                 "device": u["device"], "agent": EDGE, "attack": False})
            self.log.append({"time": day + timedelta(hours=9, minutes=rng.randint(0, 50)), "user": user, "result": "success", "ip": u["ip"], "location": u["city"],
                             "device": u["device"], "agent": EDGE, "attack": False})


def run_attack(style: str, seed=1) -> FakeService:
    rng = random.Random(seed)
    svc = FakeService(seed)
    for d in range(14):
        svc.normal_day(START + timedelta(days=d), rng)
    users = list(svc.users)
    t = ATTACK_DAY + timedelta(hours=3, minutes=14)
    if style in ("burst", "rotating"):
        for pw in ("Winter2026!", "Welcome1"):
            for n, u in enumerate(users):
                ip = "203.0.113.20" if style == "burst" else f"203.0.113.{20 + (n * 7) % 37}"
                svc.attempt(t, u, pw, ip, "Unknown", "python-requests/2.32")
                t += timedelta(seconds=2)
    elif style == "low-and-slow":
        order = users[:]
        for pw in ("Winter2026!", "Welcome1"):
            rng.shuffle(order)
            for u in order:
                t += timedelta(minutes=rng.randint(60, 150))
                svc.attempt(t, u, pw, f"203.0.113.{rng.randint(40, 90)}", "Unknown", EDGE)
    elif style == "ai-adaptive":
        t = ATTACK_DAY + timedelta(hours=9, minutes=5)
        guesses = ["ExampleLtd2026!", "Winter2026!"]  # the company name and the season: what a model guesses first
        wait = timedelta(minutes=11)
        for pw in guesses:
            for u in sorted(users, key=lambda x: rng.random()):
                if t.hour >= 17:  # keeps to office hours
                    t = t.replace(hour=9, minute=rng.randint(0, 30)) + timedelta(days=1)
                city = svc.users[u]["city"]
                r = svc.attempt(t, u, pw, f"203.0.113.{100 + rng.randint(0, 120)}", city, EDGE)
                if r == "locked":  # reads the response and backs off
                    wait *= 2
                t += wait + timedelta(seconds=rng.randint(0, 300))
    else:
        raise ValueError("style must be burst, rotating, low-and-slow or ai-adaptive")
    svc.log.sort(key=lambda r: r["time"])
    return svc


def to_csv(log: list[dict]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "user", "event", "result", "ip", "location", "mfa", "device", "user_agent"])
    for r in log:
        res = {"mfa_denied": "failure", "locked": "failure"}.get(r["result"], r["result"])
        mfa = "denied" if r["result"] == "mfa_denied" else ("passed" if r["result"] == "success" else "")
        w.writerow([r["time"].strftime("%Y-%m-%dT%H:%M:%SZ"), r["user"], "signin", res, r["ip"], r["location"], mfa, r["device"], r["agent"]])
    return out.getvalue()


# ---------------------------------------------------------------- detections
def detect(csv_text: str) -> dict:
    """Run six detections on a sign-in log. Each returns caught (bool) and why."""
    rows = story.parse(csv_text)
    fails = [r for r in rows if not r["ok"]]
    out = {}
    by_ip = defaultdict(list)
    for r in fails:
        by_ip[r["ip"]].append(r["time"])
    worst = 0
    for ts in by_ip.values():
        ts.sort()
        j = 0
        for i in range(len(ts)):
            while ts[i] - ts[j] > timedelta(hours=1):
                j += 1
            worst = max(worst, i - j + 1)
    out["per-address"] = {"name": "10+ failures from one address in an hour", "caught": worst >= 10, "why": f"Most failures from one address in an hour: {worst}."}
    camps = story.campaigns(rows)
    out["campaign"] = {"name": "Login story builder: one network, 5+ accounts in 10 minutes", "caught": bool(camps),
                       "why": f"{len(camps)} campaign(s) found." if camps else "No 10-minute window with 5+ accounts from one network range."}
    per_day = Counter(r["time"].date() for r in fails)
    days = sorted(per_day)
    end = rows[-1]["time"]
    cut = (end - timedelta(days=RECENT_DAYS)).date()
    hist = [per_day[d] for d in days if d < cut] or [0]
    recent = max((per_day[d] for d in days if d >= cut), default=0)
    limit = max(10, 3 * max(hist))
    out["org-rate"] = {"name": "Company-wide failures per day above 3x the usual worst", "caught": recent > limit, "why": f"Worst recent day: {recent} failures; alarm above {limit}."}
    acct_day = defaultdict(set)
    for r in fails:
        acct_day[r["time"].date()].add(r["user"])
    hist_accts = [len(acct_day[d]) for d in days if d < cut] or [0]
    recent_accts = max((len(acct_day[d]) for d in days if d >= cut), default=0)
    alimit = max(8, 3 * max(hist_accts))
    out["accounts-per-day"] = {"name": "Distinct accounts failing in a day above 3x the usual worst", "caught": recent_accts > alimit,
                               "why": f"Most distinct accounts failing in a recent day: {recent_accts}; alarm above {alimit}."}
    succ = [r for r in rows if r["ok"] and r["time"].date() >= cut]
    if succ and any(r["time"].date() < cut for r in rows):
        prof = baseline.profile(csv_text, cut.isoformat())
        flagged = [x for x in prof["results"] if x["score"] >= 30]
        out["baseline"] = {"name": "Login baseline profiler: any recent successful sign-in scoring 30+", "caught": bool(flagged),
                           "why": "; ".join(f"{x['user']} {x['score']}" for x in flagged[:4]) or "Every recent successful sign-in looked close enough to normal."}
    return out


def simulate(style: str) -> dict:
    svc = run_attack(style)
    attack = [r for r in svc.log if r["attack"]]
    text = to_csv(svc.log)
    det = detect(text)
    locked = sorted({r["user"] for r in attack if r["result"] == "locked"})
    guessed = sorted({r["user"] for r in attack if r["result"] in ("success", "mfa_denied")})
    broke_in = sorted({r["user"] for r in attack if r["result"] == "success"})
    det["lockouts"] = {"name": "Account lockouts (5 failures in 15 minutes)", "caught": bool(locked), "why": f"{len(locked)} account(s) locked." if locked else "No account hit 5 failures in 15 minutes."}
    span = attack[-1]["time"] - attack[0]["time"]
    return {"style": style, "attempts": len(attack), "accounts": len({r["user"] for r in attack}), "addresses": len({r["ip"] for r in attack}),
            "duration": _span(span), "guessed": guessed, "broke_in": broke_in, "locked": locked, "detections": det, "csv": text}


def _span(d: timedelta) -> str:
    s = d.total_seconds()
    return f"{int(s // 60)} minutes" if s < 7200 else f"{s / 3600:.0f} hours" if s < 172800 else f"{s / 86400:.1f} days"


SHORT = {"per-address": "Per address, 1 hour", "lockouts": "Lockouts", "campaign": "Spray campaign, 10 min", "org-rate": "Company failures a day",
         "accounts-per-day": "Accounts failing a day", "baseline": "Baseline on successes"}
STYLES = {"burst": "Burst from one address", "rotating": "Rotating addresses", "low-and-slow": "Low and slow", "ai-adaptive": "AI-adaptive"}


def all_styles() -> dict:
    sims = [simulate(s) for s in STYLES]
    det_keys = list(sims[0]["detections"].keys() | {"baseline"})
    order = ["per-address", "lockouts", "campaign", "org-rate", "accounts-per-day", "baseline"]
    names = {}
    findings = []
    for s in sims:
        caught = [k for k in order if s["detections"].get(k, {}).get("caught")]
        for k, v in s["detections"].items():
            names[k] = v["name"]
        why = [f"{s['attempts']} attempts on {s['accounts']} accounts from {s['addresses']} address(es) over {s['duration']}.",
               f"Passwords guessed: {', '.join(s['guessed']) or 'none'}. MFA stopped all but: {', '.join(s['broke_in']) or 'none'}."]
        why += [f"{'Caught' if s['detections'][k]['caught'] else 'Missed'} by: {s['detections'][k]['name']}. {s['detections'][k]['why']}" for k in order if k in s["detections"]]
        if s["style"] == "ai-adaptive":
            why.append("The AI-style attacker guessed passwords from the company name and season, backed off when it saw lockouts, kept to office hours and used each victim's own city.")
        score = 100 - round(100 * len(caught) / len([k for k in order if k in s["detections"]]))
        findings.append({"score": score, "tone": "bad" if score >= 60 else "warn" if score >= 30 else "good", "title": STYLES[s["style"]],
                         "subtitle": f"caught by {len(caught)} of {len([k for k in order if k in s['detections']])} detections", "why": why,
                         "fields": [["Accounts locked", len(s["locked"])], ["Broke in (no MFA)", ", ".join(s["broke_in"]) or "none"]]})
    matrix = [[STYLES[s["style"]]] + [("caught" if s["detections"][k]["caught"] else "missed") if k in s["detections"] else "n/a" for k in order] for s in sims]
    return {
        "summary": "Four simulated attacks on a pretend login service (40 made-up accounts, lockout after 5 failures, MFA on all but one service account). Nothing touched a network.",
        "verdict": {"level": "warn", "label": "Classic alarms miss the patient and adaptive attacks",
                    "why": "Score = how much of the attack went unnoticed. Short-window and per-address rules catch the noisy styles; company-wide daily counts and MFA are what hold against the slow and adaptive ones."},
        "tiles": [[sum(len(s["broke_in"]) for s in sims), "break-ins across the four runs (always the one account without MFA)", "bad"], [sum(len(s["locked"]) for s in sims), "accounts locked out by the attacks", "warn"],
                  [sum(s["attempts"] for s in sims), "simulated attempts", "dim"]],
        "notes": ["Fixes that hold up: MFA everywhere (the only break-ins are the service account without it), banned-password lists that include your company name and seasons, and alarms on company-wide failures per day, not just per address or per 10 minutes."],
        "findings": findings, "findings_title": "How much of each attack went unnoticed",
        "table": {"title": "Which detections caught which attack", "headers": ["Attack"] + [SHORT[k] for k in order], "rows": matrix},
        "logs": {s["style"]: s["csv"] for s in sims},
    }


def _analyse(body):
    if body.get("sample"):
        r = all_styles()
        r.pop("logs")
        return r
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Send a sign-in log as text (CSV or JSON).")
    det = detect(t)
    findings = [{"score": 0 if v["caught"] else 50, "tone": "good" if v["caught"] else "warn", "title": v["name"], "subtitle": "caught" if v["caught"] else "nothing",
                 "why": [v["why"]]} for v in det.values()]
    return {"summary": "The detections run on your log (lockouts aren't visible in a log, so that one is skipped).",
            "verdict": {"level": "warn" if any(v["caught"] for v in det.values()) else "good", "label": f"{sum(v['caught'] for v in det.values())} of {len(det)} detections fired", "why": "On the log you gave."},
            "tiles": [], "findings": findings}


API = {"analyse": _analyse, "log": lambda body: {"csv": simulate(body.get("style", "ai-adaptive"))["csv"]}}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Simulate password sprays against a fake in-memory service and score the detections.")
    p.add_argument("--style", choices=list(STYLES))
    p.add_argument("--write-log", metavar="PATH", help="Save the simulated sign-in log (for the login story and baseline tools).")
    a = p.parse_args(argv)
    if a.style:
        s = simulate(a.style)
        if a.write_log:
            Path(a.write_log).write_text(s["csv"], encoding="utf-8")
        print(f"{STYLES[a.style]}: {s['attempts']} attempts, guessed {s['guessed']}, broke in {s['broke_in']}, locked {len(s['locked'])}")
        for k, v in s["detections"].items():
            print(f"  {'CAUGHT' if v['caught'] else 'missed'}  {v['name']}: {v['why']}")
        return 0
    r = all_styles()
    print(r["table"]["headers"])
    for row in r["table"]["rows"]:
        print(row)
    return 0


if __name__ == "__main__":
    sys.exit(main())
