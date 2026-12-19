#!/usr/bin/env python3
"""Alert noise reduction filter.

Too many alerts is a security problem: people stop reading them, and the real one gets
lost. This tool does three things with a batch of alerts:

  1. Groups duplicates into cases: forty identical alerts from one machine in an hour are
     one thing to look at, not forty.
  2. Ranks the noisiest rules and explains why each is noisy (one machine, one scheduled
     job, one account, false alarms).
  3. Suggests suppressions: rules for hiding the noise. Carefully.

The careful part, because attackers use AI agents:
  An attacker who knows what you ignore can shape their activity to look exactly like it,
  and an AI agent can test variations until something slips through. So a suggestion here
  is always narrow (one rule plus one machine, account or address, never a whole rule), it
  expires, it explains how an attacker could hide behind it, and it is replayed against the
  history to check it would not have hidden a real attack. Suppressed alerts are not deleted:
  they come back ("resurface") when something about them changes:
    - the severity is P1, or the alert is tagged AI-related or machine-speed
    - the volume jumps well above the usual rate
    - it happens outside the hours the noise normally happens
  Some patterns are never suggested at all: anything with a P1, anything that was ever a
  real (true positive) alert, AI-related or machine-speed rules, and noise spread so widely
  that only hiding the whole rule would help.

Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import io
import json
import os
import random
import re
import statistics
import sys
import tempfile
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEFAULT_STORE = HERE / "noise.local.json"   # accepted suppressions, kept out of git
ENTITIES = ("host", "user", "src")
ENTITY_WORDS = {"host": "machine", "user": "account", "src": "source address"}
GROUP_WINDOW_S = 3600
MIN_RULE_VOLUME = 10
MIN_SHARE = 0.6
MIN_FP = 0.8
MAX_DAYS = 90
DEFAULT_DAYS = 30
HIGH_VALUE = re.compile(r"(^|[-_.])(dc|domain|jump|bastion|admin|adm|pam|vault|ca|backup|exchange|sql|db|fin|finance|hr|payroll|ceo|cfo)([-_.\d]|$)", re.I)


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_metrics = _load(REPO / "soc-metrics-python" / "metrics.py", "secops_noise_metrics")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def clean(value, limit: int = 120) -> str:
    text = "" if value is None else str(value)
    text = _CONTROL.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", text).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Reading alerts: the SOC metrics CSV, plus who and where
# ---------------------------------------------------------------------------

ENTITY_ALIASES = {
    "host": ("host", "hostname", "computer", "device", "endpoint", "asset", "machine"),
    "user": ("user", "username", "account", "user_name", "principal", "identity"),
    "src": ("src", "src_ip", "source_ip", "client_ip", "ip", "remote_ip", "origin"),
}


def read_csv(text: str) -> tuple[list[dict], list[str]]:
    """Alerts from CSV: the same columns as SOC metrics, plus optional host, user and src."""
    if _metrics is None:
        raise RuntimeError("the SOC metrics tool is needed to read CSVs")
    alerts, problems = _metrics.read_csv(text)
    rows = list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))
    header = [h.strip().lower().replace(" ", "_") for h in rows[0]] if rows else []
    cols = {k: next((i for i, h in enumerate(header) if h in names), None) for k, names in ENTITY_ALIASES.items()}
    # metrics.read_csv keeps row order and skips bad/blank rows; line numbers let us line the rows back up
    by_id = {}
    for n, row in enumerate(rows[1:], start=2):
        if any(c.strip() for c in row):
            by_id.setdefault(f"row-{n}", row)
    id_col = next((i for i, h in enumerate(header) if h in _metrics.ALIASES["id"]), None)
    lookup = {}
    for n, row in enumerate(rows[1:], start=2):
        key = clean(row[id_col], 40) if id_col is not None and id_col < len(row) and row[id_col].strip() else f"row-{n}"
        lookup[key] = row
    for a in alerts:
        row = lookup.get(a["id"], [])
        for k, i in cols.items():
            a[k] = clean(row[i], 80).lower() if i is not None and i < len(row) and row[i].strip() else ""
    return alerts, problems


# ---------------------------------------------------------------------------
# Synthetic fortnight, for trying it out
# ---------------------------------------------------------------------------

def sample_csv(days: int = 14, seed: int = 11, end: datetime | None = None) -> str:
    """Made-up alerts with the kinds of noise real SOCs see, plus a few real attacks hidden inside noisy rules."""
    rng = random.Random(seed)
    end = (end or datetime.now(timezone.utc)).replace(hour=0, minute=0, second=0, microsecond=0)
    start = end - timedelta(days=days)
    rows = []

    def add(t, sev, source, rule, host="", user="", src="", outcome="false_positive", tags="", ack_min=None):
        if t >= end:
            return
        ack = t + timedelta(minutes=ack_min if ack_min is not None else rng.uniform(5, 240))
        res = ack + timedelta(minutes=rng.uniform(5, 120)) if outcome != "open" else end + timedelta(days=1)
        outcome = "" if outcome == "open" else outcome
        rows.append([f"N-{len(rows) + 1:05d}", _iso(t), sev, source, rule, _iso(min(ack, end)), _iso(res) if res < end else "",
                     outcome if res < end else "", tags, host, user, src])

    hosts = [f"wks-{i:03d}" for i in range(1, 60)]
    users = [f"user{i:02d}" for i in range(1, 40)]
    t = start
    while t < end:
        # 1. A build server's scheduled test job drops the antivirus test file every 15 minutes.
        for q in range(96):
            add(t + timedelta(minutes=15 * q, seconds=rng.randint(0, 20)), "P4", "EDR", "Antivirus test file detected", host="build-01")
        # 2. The company VPN exit address trips impossible-travel all day.
        for _ in range(rng.randint(14, 22)):
            add(t + timedelta(minutes=rng.randint(420, 1260)), "P3", "Identity provider", "Impossible travel sign-in",
                user=rng.choice(users), src="198.51.100.20")
        for _ in range(rng.randint(1, 3)):
            add(t + timedelta(minutes=rng.randint(0, 1439)), "P3", "Identity provider", "Impossible travel sign-in",
                user=rng.choice(users), src=f"203.0.113.{rng.randint(2, 250)}", outcome=rng.choice(["false_positive", "benign"]))
        # 3. USB sticks everywhere: mostly harmless.
        for _ in range(rng.randint(4, 9)):
            add(t + timedelta(minutes=rng.randint(480, 1080)), "P4", "EDR", "USB storage connected", host=rng.choice(hosts), user=rng.choice(users))
        # 4. Newly registered domains: noisy but spread across the whole company.
        for _ in range(rng.randint(8, 14)):
            add(t + timedelta(minutes=rng.randint(0, 1439)), "P3", "DNS", "DNS query to newly registered domain", host=rng.choice(hosts),
                outcome="false_positive" if rng.random() < 0.75 else "benign")
        # 5. IT admins run encoded PowerShell from the jump server.
        for _ in range(rng.randint(3, 7)):
            add(t + timedelta(minutes=rng.randint(480, 1080)), "P2", "EDR", "PowerShell encoded command", host="admin-jump-01", user="it-admin")
        # 6. The AI chat app's gateway complains about prompt volume.
        for _ in range(rng.randint(5, 9)):
            add(t + timedelta(minutes=rng.randint(420, 1320)), "P3", "AI gateway", "Unusual prompt volume to LLM gateway", host="app-chat-01", tags="ai")
        # 7. A file server's disk-space alert repeats while the disk stays full.
        for q in range(0, 24, 2):
            add(t + timedelta(hours=q, minutes=rng.randint(0, 5)), "P4", "Monitoring", "Disk nearly full", host="fs-02", outcome="benign")
        # 8. The weekly authorised vulnerability scan, Tuesday 01:00 to 03:59.
        if t.weekday() == 1:
            for _ in range(60):
                add(t + timedelta(hours=1, minutes=rng.randint(0, 179)), "P3", "Firewall", "Port scan against DMZ", src="192.0.2.50", outcome="benign")
        t += timedelta(days=1)
    # Real attacks hiding in noisy rules: what a too-broad suppression would have hidden.
    add(start + timedelta(days=days - 4, hours=14, minutes=12), "P3", "EDR", "USB storage connected", host="fin-laptop-07", user="user17",
        outcome="true_positive", ack_min=12)
    add(start + timedelta(days=days - 6, hours=3, minutes=41), "P3", "Identity provider", "Impossible travel sign-in", user="user05",
        src="203.0.113.66", outcome="true_positive", ack_min=30)
    # An attacker on the build server imitating its noise, at 3am and at machine speed.
    burst = start + timedelta(days=days - 2, hours=3, minutes=2)
    for i in range(25):
        add(burst + timedelta(seconds=i * 9), "P4", "EDR", "Antivirus test file detected", host="build-01", outcome="true_positive",
            tags="machine_speed", ack_min=45)
    # The vulnerability scanner's address, scanning on the wrong day: still open, nobody has looked yet.
    odd = start + timedelta(days=days - 1)
    while odd.weekday() == 1:
        odd -= timedelta(days=1)
    for i in range(6):
        add(odd + timedelta(hours=15, minutes=20 + i), "P3", "Firewall", "Port scan against DMZ", src="192.0.2.50", outcome="open")
    # A machine-speed password spray, never something to suppress.
    spray = start + timedelta(days=days - 8, hours=2, minutes=30)
    for i in range(40):
        add(spray + timedelta(seconds=i * 6), "P2", "VPN", "Password spray against VPN", src="203.0.113.99", user=rng.choice(users),
            outcome="true_positive", tags="machine_speed", ack_min=25)
    rows.sort(key=lambda r: r[1])
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["id", "created", "severity", "source", "rule", "acknowledged", "resolved", "outcome", "tags", "host", "user", "src"])
    w.writerows(rows)
    return out.getvalue()


# ---------------------------------------------------------------------------
# 1. Grouping duplicates into cases
# ---------------------------------------------------------------------------

MAX_CASE_S = 24 * 3600


def group(alerts: list[dict], window_s: int = GROUP_WINDOW_S) -> list[dict]:
    """Same rule, same machine, account and address, each within `window_s` of the last: one case.

    A case never swallows a change of pattern, because that is how an attacker would hide inside
    noise: a new case starts when an alert is machine-speed or AI-tagged and the case so far was not
    (or the other way round), when it is more severe than the case so far, or when the case has run
    for a day."""
    by_key = defaultdict(list)
    for a in sorted(alerts, key=lambda x: x["created"]):
        by_key[(a["rule"], a.get("host", ""), a.get("user", ""), a.get("src", ""))].append(a)
    cases = []
    for key, items in by_key.items():
        current = [items[0]]
        for a in items[1:]:
            same_pace = (a["machine_speed"] or a["ai"]) == (current[-1]["machine_speed"] or current[-1]["ai"])
            no_worse = a["severity"] >= min(x["severity"] for x in current)
            young = (a["created"] - current[0]["created"]).total_seconds() < MAX_CASE_S
            if (a["created"] - current[-1]["created"]).total_seconds() <= window_s and same_pace and no_worse and young:
                current.append(a)
            else:
                cases.append((key, current))
                current = [a]
        cases.append((key, current))
    out = []
    for (rule, host, user, src), items in cases:
        out.append({"rule": rule, "host": host, "user": user, "src": src, "count": len(items),
                    "first": _iso(items[0]["created"]), "last": _iso(items[-1]["created"]),
                    "severity": min(a["severity"] for a in items), "real": sum(1 for a in items if a["outcome"] == "true_positive"),
                    "machine_speed": any(a["machine_speed"] for a in items)})
    return sorted(out, key=lambda c: -c["count"])


# ---------------------------------------------------------------------------
# 2 and 3. Noisy rules and narrow suppression suggestions
# ---------------------------------------------------------------------------

def _every(times: list[datetime]) -> tuple[bool, int | None]:
    """Does it happen like clockwork? Returns (regular, typical gap in seconds)."""
    if len(times) < 10:
        return False, None
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:]) if (b - a).total_seconds() > 0]
    if len(gaps) < 9:
        return False, None
    med = statistics.median(gaps)
    spread = statistics.median([abs(g - med) for g in gaps]) / med if med else 9
    return spread < 0.1, int(med)


def _hours(items: list[dict]) -> list[int]:
    """The hours of the day this noise normally happens (covering 95% of it)."""
    counts = Counter(a["created"].hour for a in items)
    total, kept, out = sum(counts.values()), 0, []
    for hour, n in counts.most_common():
        if kept / total >= 0.95:
            break
        out.append(hour)
        kept += n
    return sorted(out)


def _weekdays(items: list[dict]) -> list[int]:
    counts = Counter(a["created"].weekday() for a in items)
    return sorted(d for d, n in counts.items() if n / len(items) >= 0.1)


def _fmt_gap(s: int) -> str:
    if s < 60:
        return f"{s} seconds"
    return f"{s // 60} minutes" if s < 3600 else f"{s / 3600:g} hours"


def _blend_in(entity: str, value: str, rule: str, regular: bool, hours: list[int]) -> str:
    """How an attacker, or their AI agent, could hide behind this suppression."""
    if entity == "host":
        text = (f"Anyone who gets onto {value} can trigger '{rule}' without anyone looking. An AI agent that lands there would "
                "learn what the machine normally does and copy it.")
    elif entity == "user":
        text = f"Anyone who steals the {value} account inherits the free pass for '{rule}'."
    else:
        text = (f"Anyone who takes over {value}, or the system behind it, can trigger '{rule}' unseen. Attackers deliberately "
                "route through trusted addresses.")
    if regular:
        text += " The pattern is clockwork, so an attacker can time activity to sit inside it."
    if hours and len(hours) < 24:
        text += " Activity outside its usual hours still resurfaces."
    return text


def suggest(alerts: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """Returns (rule ranking, suggestions, patterns we refuse to suppress, with reasons)."""
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a["rule"]].append(a)
    total = len(alerts) or 1
    ranking, suggestions, refused = [], [], []
    for rule, items in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        closed = [a for a in items if a["outcome"]]
        noise = [a for a in closed if a["outcome"] in ("false_positive", "benign", "duplicate")]
        real = [a for a in items if a["outcome"] == "true_positive"]
        times = sorted(a["created"] for a in items)
        regular, gap = _every(times)
        tops = {}
        for e in ENTITIES:
            vals = Counter(a.get(e, "") for a in items if a.get(e, ""))
            if vals:
                value, n = vals.most_common(1)[0]
                tops[e] = (value, n / len(items), len(vals))
        why = []
        if closed and len(noise) / len(closed) >= MIN_FP:
            why.append(f"{round(100 * len(noise) / len(closed))}% of closed alerts were harmless")
        for e, (value, share, distinct) in tops.items():
            if share >= MIN_SHARE:
                why.append(f"{round(share * 100)}% come from one {ENTITY_WORDS[e]} ({value})")
        if regular:
            why.append(f"arrives like clockwork, about every {_fmt_gap(gap)}")
        ranking.append({"rule": rule, "source": items[0]["source"], "count": len(items), "share_pct": round(100 * len(items) / total, 1),
                        "noise_pct": round(100 * len(noise) / len(closed), 1) if closed else None, "real": len(real), "why": why,
                        "severities": dict(Counter(a["severity"] for a in items))})
        if len(items) < MIN_RULE_VOLUME:
            continue

        def refuse(reason, scope=None):
            refused.append({"rule": rule, "count": len(items), "scope": scope, "reason": reason})

        if sum(1 for a in items if a["ai"]) / len(items) >= 0.5:
            refuse("An AI-related detection (AI services, agents, prompts). Attackers using AI agents are exactly what it exists to catch. "
                   "Tune it instead of hiding it.")
            continue
        if sum(1 for a in items if a["machine_speed"]) / len(items) >= 0.5:
            refuse("Mostly machine-speed bursts: the pace of scripts and AI agents. Never hide that.")
            continue
        # Best narrow scope: the one entity value that holds most of the noise.
        scope = None
        for e in ENTITIES:
            if e in tops and tops[e][1] >= MIN_SHARE:
                if scope is None or tops[e][1] > scope[2]:
                    scope = (e, tops[e][0], tops[e][1])
        if scope is None:
            refuse("Too spread out: no single machine, account or address holds most of it, so only hiding the whole rule would help. "
                   "A whole-rule suppression is a blind spot. Tune the rule itself (thresholds, better logic) instead.")
            continue
        e, value, share = scope
        subset = [a for a in items if a.get(e, "") == value]
        sub_closed = [a for a in subset if a["outcome"]]
        sub_noise = [a for a in sub_closed if a["outcome"] in ("false_positive", "benign", "duplicate")]
        sub_real = [a for a in subset if a["outcome"] == "true_positive"]
        label = f"{ENTITY_WORDS[e]} {value}"
        if any(a["severity"] == "P1" for a in subset):
            refuse("Includes P1 alerts. Critical alerts are never suppressed.", label)
            continue
        if sub_real:
            refuse(f"{len(sub_real)} alert{'s' if len(sub_real) > 1 else ''} from {label} turned out to be real. Suppressing it would "
                   "have hidden an actual attack.", label)
            continue
        if not sub_closed or len(sub_noise) / len(sub_closed) < MIN_FP:
            refuse(f"Not enough evidence that {label} is harmless (fewer than 80% of its closed alerts were false alarms).", label)
            continue
        sub_regular, sub_gap = _every(sorted(a["created"] for a in subset))
        hours, weekdays = _hours(subset), _weekdays(subset)
        risk = "low"
        notes = []
        if HIGH_VALUE.search(value):
            risk = "high"
            notes.append(f"{value} looks like a high-value system or account. Attackers aim for exactly these.")
        if any(a["severity"] == "P2" for a in subset):
            risk = "high" if risk == "high" else "medium"
            notes.append("Includes P2 alerts.")
        buckets = sorted(Counter(a["created"].strftime("%Y-%m-%dT%H") for a in subset).values())
        busy_hour = buckets[min(len(buckets) - 1, int(0.95 * (len(buckets) - 1)))]  # a busy but normal hour
        suggestions.append({
            "id": f"S{len(suggestions) + 1}", "rule": rule, "entity": e, "value": value, "scope_label": label,
            "count": len(subset), "rule_count": len(items), "reduction_pct": round(100 * len(subset) / total, 1),
            "noise_pct": round(100 * len(sub_noise) / len(sub_closed), 1), "risk": risk, "notes": notes,
            "evidence": [f"{len(subset)} of {len(items)} '{rule}' alerts come from {label}",
                         f"{round(100 * len(sub_noise) / len(sub_closed))}% of them were closed as harmless, none were real"]
                        + ([f"arrives like clockwork, about every {_fmt_gap(sub_gap)}"] if sub_regular else []),
            "blend_in": _blend_in(e, value, rule, sub_regular, hours),
            "watch": {"hours": hours, "weekdays": weekdays, "max_per_hour": max(3, busy_hour * 2),
                      "severity_at_most": max(a["severity"] for a in subset)},
            "recommended": risk != "high",
        })
    order = {"low": 0, "medium": 1, "high": 2}
    suggestions.sort(key=lambda s: (order[s["risk"]], -s["count"]))
    return ranking, suggestions, refused


# ---------------------------------------------------------------------------
# Replay: what would these suppressions have hidden?
# ---------------------------------------------------------------------------

def _matches(s: dict, a: dict) -> bool:
    return a["rule"] == s["rule"] and a.get(s["entity"], "") == s["value"]


def replay(alerts: list[dict], suppressions: list[dict]) -> dict:
    """Apply suppressions to past alerts. Hidden alerts that were real are blind spots.
    An alert resurfaces (stays visible) when it is P1 or more severe than the noise, AI-related or machine-speed,
    outside the noise's usual hours or weekdays, or part of a spike above the usual rate."""
    hidden, resurfaced, per = [], [], {}
    hourly = Counter()
    for s in suppressions:
        per[s["id"]] = {"hidden": 0, "resurfaced": 0, "hidden_real": 0}
    for a in sorted(alerts, key=lambda x: x["created"]):
        s = next((s for s in suppressions if _matches(s, a)), None)
        if s is None:
            continue
        w = s["watch"]
        bucket = (s["id"], a["created"].strftime("%Y-%m-%dT%H"))
        hourly[bucket] += 1
        reasons = []
        if a["severity"] == "P1" or a["severity"] < w["severity_at_most"]:
            reasons.append(f"severity {a['severity']}")
        if a["ai"] or a["machine_speed"]:
            reasons.append("AI-related or machine-speed")
        if w["hours"] and a["created"].hour not in w["hours"]:
            reasons.append(f"outside its usual hours ({a['created'].strftime('%H:%M')} UTC)")
        if w["weekdays"] and a["created"].weekday() not in w["weekdays"]:
            reasons.append("on an unusual day")
        if hourly[bucket] > w["max_per_hour"]:
            reasons.append(f"spike: {hourly[bucket]} in one hour, usual at most {w['max_per_hour']}")
        item = {"id": a["id"], "time": _iso(a["created"]), "rule": a["rule"], "scope": s["scope_label"], "severity": a["severity"],
                "real": a["outcome"] == "true_positive", "suppression": s["id"]}
        if reasons:
            item["reasons"] = reasons
            resurfaced.append(item)
            per[s["id"]]["resurfaced"] += 1
        else:
            hidden.append(item)
            per[s["id"]]["hidden"] += 1
            per[s["id"]]["hidden_real"] += item["real"]
    real_hidden = [h for h in hidden if h["real"]]
    real_caught = [r for r in resurfaced if r["real"]]
    return {"total": len(alerts), "hidden": len(hidden), "left": len(alerts) - len(hidden),
            "reduction_pct": round(100 * len(hidden) / len(alerts), 1) if alerts else 0.0,
            "resurfaced": len(resurfaced), "resurfaced_samples": resurfaced[:25],
            "real_hidden": real_hidden[:25], "real_hidden_count": len(real_hidden),
            "real_resurfaced": real_caught[:25], "real_resurfaced_count": len(real_caught), "per_suppression": per}


def shortcut(alerts: list[dict], top: int = 5) -> dict:
    """What the common shortcut would do: switch off the noisiest rules entirely, with nothing watching."""
    rules = [r for r, _ in Counter(a["rule"] for a in alerts).most_common(top)]
    hidden = [a for a in alerts if a["rule"] in rules]
    real = [a for a in hidden if a["outcome"] == "true_positive"]
    return {"rules": rules, "hidden": len(hidden), "reduction_pct": round(100 * len(hidden) / len(alerts), 1) if alerts else 0.0,
            "real_hidden_count": len(real),
            "real_hidden": [{"id": a["id"], "time": _iso(a["created"]), "rule": a["rule"], "severity": a["severity"],
                             "where": a.get("host") or a.get("user") or a.get("src") or ""} for a in real[:25]]}


def analyse(alerts: list[dict], accepted: list[dict] | None = None) -> dict:
    ranking, suggestions, refused = suggest(alerts)
    cases = group(alerts)
    low_med = [s for s in suggestions if s["recommended"]]
    return {
        "replay_shortcut": shortcut(alerts, 5),
        "alerts": len(alerts), "cases": len(cases), "case_reduction_pct": round(100 * (1 - len(cases) / len(alerts)), 1) if alerts else 0.0,
        # pattern breaks (machine-speed cases) first, then the biggest
        "storms": sorted([c for c in cases if c["count"] >= 5], key=lambda c: (not c["machine_speed"], -c["count"]))[:20],
        "ranking": ranking[:15], "suggestions": suggestions, "refused": refused,
        "replay_recommended": replay(alerts, low_med),
        "replay_accepted": replay(alerts, accepted or []),
        "start": _iso(min(a["created"] for a in alerts)) if alerts else None,
        "end": _iso(max(a["created"] for a in alerts)) if alerts else None,
    }


# ---------------------------------------------------------------------------
# Accepted suppressions
# ---------------------------------------------------------------------------

class Store:
    def __init__(self, path: Path | str = DEFAULT_STORE, clock=None):
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.lock = threading.RLock()

    def _load(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "next_id": 1, "suppressions": []}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("suppressions"), list):
            raise ValueError("the suppression file is damaged")
        return data

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".noise-", suffix=".json", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def active(self) -> list[dict]:
        now = self.clock()
        with self.lock:
            items = self._load()["suppressions"]
        out = []
        for s in items:
            s = dict(s)
            expires = datetime.strptime(s["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            s["status"] = "retired" if s.get("retired_at") else "expired" if expires < now else "active"
            s["days_left"] = (expires - now).days
            out.append(s)
        return out

    def accept(self, suggestion: dict, owner: str, reason: str, days: int = DEFAULT_DAYS, actor: str = "person") -> dict:
        if not isinstance(suggestion, dict) or not all(k in suggestion for k in ("rule", "entity", "value", "watch")):
            raise ValueError("send the suggestion as returned by analyse")
        if suggestion["entity"] not in ENTITIES or not str(suggestion["value"]).strip():
            raise PermissionError("Suppressions must be scoped to one machine, account or address. Whole-rule suppressions are not allowed.")
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_DAYS:
            raise ValueError(f"days must be a whole number from 1 to {MAX_DAYS}")
        owner, reason = clean(owner, 60), clean(reason, 300)
        if not owner:
            raise PermissionError("Every suppression needs an owner.")
        if len(reason) < 10:
            raise PermissionError("Say why this noise is safe to hide, in a sentence.")
        w = suggestion["watch"]
        if not isinstance(w, dict) or not isinstance(w.get("max_per_hour"), int):
            raise ValueError("the suggestion's watch conditions are missing")
        now = self.clock().replace(microsecond=0)
        with self.lock:
            data = self._load()
            if any(s["rule"] == suggestion["rule"] and s["entity"] == suggestion["entity"] and s["value"] == suggestion["value"]
                   and not s.get("retired_at") for s in data["suppressions"]):
                raise PermissionError("That suppression already exists.")
            item = {"id": f"SUP-{data['next_id']:04d}", "rule": clean(suggestion["rule"]), "entity": suggestion["entity"],
                    "value": clean(suggestion["value"], 80), "scope_label": f"{ENTITY_WORDS[suggestion['entity']]} {clean(suggestion['value'], 80)}",
                    "watch": {"hours": [int(h) for h in w.get("hours", []) if 0 <= int(h) <= 23],
                              "weekdays": [int(d) for d in w.get("weekdays", []) if 0 <= int(d) <= 6],
                              "max_per_hour": max(1, int(w["max_per_hour"])),
                              "severity_at_most": w.get("severity_at_most") if w.get("severity_at_most") in ("P2", "P3", "P4") else "P4"},
                    "risk": suggestion.get("risk", "unknown"), "owner": owner, "reason": reason, "accepted_by": actor,
                    "accepted_at": _iso(now), "expires": _iso(now + timedelta(days=days)), "retired_at": None}
            data["next_id"] += 1
            data["suppressions"].append(item)
            self._save(data)
            return item

    def retire(self, sup_id, reason: str, actor: str = "person") -> dict:
        reason = clean(reason, 300)
        if len(reason) < 5:
            raise PermissionError("Say why it is being retired.")
        with self.lock:
            data = self._load()
            s = next((x for x in data["suppressions"] if x["id"] == sup_id), None)
            if s is None:
                raise LookupError(f"No suppression {sup_id}.")
            if s.get("retired_at"):
                raise PermissionError(f"{sup_id} is already retired.")
            s.update(retired_at=_iso(self.clock()), retired_by=actor, retired_reason=reason)
            self._save(data)
            return s


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Group duplicate alerts, rank noisy rules and suggest narrow, watched suppressions.")
    p.add_argument("csv", nargs="?")
    p.add_argument("--sample", metavar="FILE", help="Write a synthetic fortnight of alerts and exit.")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.sample:
            Path(args.sample).write_text(sample_csv(), encoding="utf-8")
            print(f"Wrote synthetic alerts to {args.sample}")
            return 0
        if not args.csv:
            p.error("give a CSV file or --sample")
        alerts, problems = read_csv(Path(args.csv).read_text(encoding="utf-8", errors="replace"))
        result = analyse(alerts)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for prob in problems:
        print(f"! {prob}", file=sys.stderr)
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    print(f"{result['alerts']} alerts, {result['cases']} cases after grouping duplicates ({result['case_reduction_pct']}% fewer things to look at).")
    print("\nSuggested suppressions (narrow, expiring, watched):")
    for s in result["suggestions"]:
        print(f"  [{s['risk']}] {s['rule']} on {s['scope_label']}: hides {s['count']} alerts ({s['reduction_pct']}%)")
        print(f"        attacker view: {s['blend_in']}")
    print("\nWill not suggest:")
    for r in result["refused"]:
        print(f"  {r['rule']}{' on ' + r['scope'] if r['scope'] else ''}: {r['reason']}")
    sc = result["replay_shortcut"]
    print(f"\nThe shortcut (switch off the {len(sc['rules'])} noisiest rules): hides {sc['reduction_pct']}%, and would have hidden "
          f"{sc['real_hidden_count']} real attacks.")
    rr = result["replay_recommended"]
    print(f"\nReplay of the low and medium risk suggestions: {rr['hidden']} alerts hidden ({rr['reduction_pct']}%), "
          f"{rr['resurfaced']} resurfaced, real attacks hidden: {rr['real_hidden_count']}, real attacks that resurfaced: {rr['real_resurfaced_count']}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
