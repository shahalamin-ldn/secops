#!/usr/bin/env python3
"""Daily SOC metrics: the numbers a security operations manager reads every morning.

Feed it a CSV of alerts (or the alert SLA timer's queue) and it works out, per day and for
the period: how many alerts, how serious, how fast people responded, how many deadlines were
missed, which detection rules are just noise, and when alerts arrive.

It is built on one assumption: today's attackers routinely use AI agents. That changes
which numbers matter.
  - Speed gap: in 2025 the average attacker moved from first foothold to other machines in
    29 minutes, and the fastest in 27 seconds (CrowdStrike 2026 Global Threat Report).
    So the headline is how your time to acknowledge compares with that, not just whether it
    met an SLA written years ago.
  - Night and weekend: an AI agent does not sleep. Alerts outside office hours, and how much
    slower the team is then, get their own numbers.
  - Machine-speed bursts: many alerts from one rule within minutes is what automated attacks
    look like. They are found and listed.
  - AI-related alerts: alerts about AI services, agents, prompt injection or stolen AI keys
    are counted, with the change from the previous period.

Standard library only. CSV input is treated as hostile: size limits, row checks, and
formula-safe exports.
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
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SEVERITIES = ("P1", "P2", "P3", "P4")
MAX_CSV_BYTES = 20 * 1024 * 1024
MAX_ROWS = 200_000
BREAKOUT_AVG_S = 29 * 60   # CrowdStrike 2026 Global Threat Report, average eCrime breakout time in 2025
BREAKOUT_FAST_S = 27       # same report, fastest observed breakout
BURST_COUNT = 20           # alerts from one rule ...
BURST_WINDOW_S = 600       # ... within ten minutes counts as a machine-speed burst
OFFICE_START, OFFICE_END = 8, 18  # Monday to Friday, UTC

# Same service levels as the alert SLA timer (minutes). Read from its code when it is there.
_FALLBACK_POLICY = {"P1": {"ack": 15, "resolve": 240}, "P2": {"ack": 30, "resolve": 480},
                    "P3": {"ack": 240, "resolve": 1440}, "P4": {"ack": 1440, "resolve": 7200}}


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_sla = _load(REPO / "alert-sla-timer-python" / "sla.py", "secops_metrics_sla")
POLICY = {s: {"ack": _sla.POLICY[s]["ack"], "resolve": _sla.POLICY[s]["resolve"]} for s in SEVERITIES} if _sla else _FALLBACK_POLICY

# Column names people actually use, mapped to ours.
ALIASES = {
    "id": ("id", "alert_id", "alertid", "ticket", "case"),
    "created": ("created", "created_at", "detected", "detected_at", "time", "timestamp", "date"),
    "severity": ("severity", "priority", "sev", "level"),
    "source": ("source", "product", "tool", "sensor"),
    "rule": ("rule", "rule_name", "detection", "title", "name", "alert", "signature"),
    "acknowledged": ("acknowledged", "acknowledged_at", "ack", "ack_at", "assigned_at", "first_response"),
    "resolved": ("resolved", "resolved_at", "closed", "closed_at"),
    "outcome": ("outcome", "disposition", "verdict", "resolution", "classification"),
    "tags": ("tags", "labels", "flags"),
}
OUTCOMES = {
    "true_positive": ("true_positive", "true positive", "tp", "malicious", "confirmed", "incident"),
    "false_positive": ("false_positive", "false positive", "fp", "noise", "not malicious"),
    "benign": ("benign", "benign_positive", "expected", "authorised", "authorized", "allowed"),
    "duplicate": ("duplicate", "dup", "merged"),
}
SEV_WORDS = {"p1": "P1", "critical": "P1", "crit": "P1", "1": "P1", "p2": "P2", "high": "P2", "2": "P2",
             "p3": "P3", "medium": "P3", "med": "P3", "moderate": "P3", "3": "P3",
             "p4": "P4", "low": "P4", "info": "P4", "informational": "P4", "4": "P4"}
_AI = re.compile(r"\b(ai|llm|agent|agentic|prompt|mcp|copilot|chatbot|gpt|claude|gemini|openai|anthropic|model api|ai gateway)\b", re.I)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def clean(value, limit: int = 160) -> str:
    text = "" if value is None else str(value)
    text = _CONTROL.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", text).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _csv_safe(cell) -> str:
    cell = str(cell)
    return "'" + cell if cell[:1] in ("=", "+", "-", "@", "\t", "\r") else cell


def parse_time(value: str) -> datetime | None:
    value = (value or "").strip()
    if not value:
        return None
    v = value.replace("Z", "+00:00")
    for candidate in (v, v.replace(" ", "T", 1)):
        try:
            dt = datetime.fromisoformat(candidate)
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        except ValueError:
            pass
    for fmt in ("%d/%m/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise ValueError(f"cannot read the time '{clean(value, 40)}'")


def _outcome(value: str) -> str:
    v = (value or "").strip().lower()
    for key, words in OUTCOMES.items():
        if v in words:
            return key
    return "unknown" if v else ""


# ---------------------------------------------------------------------------
# Reading alerts
# ---------------------------------------------------------------------------

def read_csv(text: str) -> tuple[list[dict], list[str]]:
    """Read alerts from CSV text. Returns (alerts, problems). Bad rows are skipped and reported."""
    if not isinstance(text, str):
        raise TypeError("CSV must be text")
    if len(text.encode("utf-8", "ignore")) > MAX_CSV_BYTES:
        raise ValueError(f"CSV is larger than {MAX_CSV_BYTES // (1024 * 1024)} MB")
    text = text.lstrip("\ufeff")
    reader = csv.reader(io.StringIO(text))
    try:
        header = [h.strip().lower().replace(" ", "_") for h in next(reader)]
    except StopIteration:
        raise ValueError("the CSV is empty")
    col = {}
    for ours, names in ALIASES.items():
        for i, h in enumerate(header):
            if h in names and ours not in col:
                col[ours] = i
    if "created" not in col or "severity" not in col:
        raise ValueError("the CSV needs at least a time column (e.g. created) and a severity column")
    alerts, problems = [], []
    for n, row in enumerate(reader, start=2):
        if n - 1 > MAX_ROWS:
            problems.append(f"Stopped after {MAX_ROWS:,} rows.")
            break
        if not any(c.strip() for c in row):
            continue
        get = lambda key: row[col[key]] if key in col and col[key] < len(row) else ""
        try:
            created = parse_time(get("created"))
            if created is None:
                raise ValueError("no time")
            sev = SEV_WORDS.get(get("severity").strip().lower())
            if sev is None:
                raise ValueError(f"unknown severity '{clean(get('severity'), 20)}'")
            ack, res = parse_time(get("acknowledged")), parse_time(get("resolved"))
            if ack and ack < created:
                raise ValueError("acknowledged before it was created")
            if res and res < created:
                raise ValueError("resolved before it was created")
            rule, source, tags = clean(get("rule"), 120), clean(get("source"), 60), get("tags").lower()
            alerts.append({
                "id": clean(get("id"), 40) or f"row-{n}", "created": created, "severity": sev,
                "source": source or "unknown", "rule": rule or "(no rule name)", "acknowledged": ack, "resolved": res,
                "outcome": _outcome(get("outcome")),
                "ai": "ai" in re.split(r"[;,| ]+", tags) or bool(_AI.search(f"{rule} {source}")),
                "machine_speed": "machine_speed" in tags or "automated" in tags,
            })
        except ValueError as exc:
            if len(problems) < 25:
                problems.append(f"Row {n}: {exc}")
    return alerts, problems


def from_sla(path: str | None = None) -> list[dict]:
    """Use the alert SLA timer's queue as the source."""
    if _sla is None:
        return []
    file = Path(path or os.environ.get("SECOPS_SLA_FILE") or _sla.DEFAULT_STORE)
    if not file.exists():
        return []
    raw = json.loads(file.read_text(encoding="utf-8"))
    out = []
    for a in raw.get("alerts", []):
        res = a.get("resolution", "").lower()
        outcome = "false_positive" if "false positive" in res else "benign" if "benign" in res or "expected" in res else ("unknown" if a.get("resolved_at") else "")
        out.append({
            "id": a["id"], "created": parse_time(a["detected_at"]), "severity": a["severity"], "source": a["source"],
            "rule": clean(a["title"], 120), "acknowledged": parse_time(a.get("acknowledged_at") or ""),
            "resolved": parse_time(a.get("resolved_at") or ""), "outcome": outcome,
            "ai": bool(a.get("ai_related")), "machine_speed": bool(a.get("machine_speed")),
        })
    return out


# ---------------------------------------------------------------------------
# Synthetic month, for trying it out
# ---------------------------------------------------------------------------

RULES = [  # (rule, source, severity weights P1..P4, share of alerts, false-positive rate)
    ("Impossible travel sign-in", "Identity provider", (0, 10, 60, 30), 14, 0.86),
    ("Office macro spawned PowerShell", "EDR", (5, 55, 35, 5), 5, 0.25),
    ("Port scan against DMZ", "Firewall", (0, 2, 38, 60), 12, 0.10),
    ("Phishing email reported by user", "Mail gateway", (0, 15, 70, 15), 10, 0.45),
    ("Antivirus test file detected", "EDR", (0, 0, 10, 90), 9, 0.97),
    ("Credential dumping (LSASS access)", "EDR", (40, 55, 5, 0), 2, 0.15),
    ("MFA push fatigue", "Identity provider", (5, 70, 25, 0), 4, 0.30),
    ("New admin account created", "Directory", (10, 50, 40, 0), 3, 0.55),
    ("Large upload to file-sharing site", "Proxy", (15, 45, 35, 5), 4, 0.40),
    ("USB storage connected", "EDR", (0, 0, 15, 85), 8, 0.92),
    ("Prompt injection pattern in AI assistant input", "AI gateway", (5, 55, 35, 5), 4, 0.35),
    ("Unknown API key calling LLM gateway", "AI gateway", (20, 60, 20, 0), 2, 0.20),
    ("AI agent tool call outside its allowed scope", "Agent gateway", (10, 60, 30, 0), 2, 0.30),
    ("Password spray against VPN", "VPN", (5, 45, 45, 5), 4, 0.20),
    ("DNS query to newly registered domain", "DNS", (0, 5, 45, 50), 17, 0.80),
]
TTA_MEDIAN_MIN = {"P1": 11, "P2": 24, "P3": 95, "P4": 600}


def sample_csv(days: int = 30, seed: int = 7, end: datetime | None = None) -> str:
    """A synthetic month of alerts (clearly made up), including two night-time AI-driven bursts."""
    rng = random.Random(seed)
    end = (end or datetime.now(timezone.utc)).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=days)
    weights = [r[3] for r in RULES]
    rows = []

    def add(created, rule, source, sev, fp_rate, tags=""):
        night = created.hour < OFFICE_START or created.hour >= OFFICE_END or created.weekday() >= 5
        tta = rng.lognormvariate(0, 0.7) * TTA_MEDIAN_MIN[sev] * (2.1 if night else 1.0) * 60
        ack = created + timedelta(seconds=tta) if rng.random() > 0.03 else None
        res = None
        if ack and rng.random() > 0.08:
            res = ack + timedelta(seconds=rng.lognormvariate(0, 0.8) * POLICY[sev]["resolve"] * 18)
        if res and res > end:
            res = None
        if ack and ack > end:
            ack = None
        outcome = "" if not res else ("false_positive" if rng.random() < fp_rate else rng.choice(["true_positive", "benign", "benign"]))
        rows.append([f"SYN-{len(rows) + 1:05d}", created.strftime("%Y-%m-%dT%H:%M:%SZ"), sev, source, rule,
                     ack.strftime("%Y-%m-%dT%H:%M:%SZ") if ack else "", res.strftime("%Y-%m-%dT%H:%M:%SZ") if res else "", outcome, tags])

    t = start
    while t < end:
        day_load = 1.25 if t.weekday() < 5 else 0.6
        for _ in range(int(rng.gauss(26, 5) * day_load)):
            hour = int(min(23, max(0, rng.gauss(13, 4.5)))) if rng.random() > 0.25 else rng.randrange(24)
            created = t.replace(hour=hour, minute=rng.randrange(60), second=rng.randrange(60))
            rule, source, sev_w, _, fp = rng.choices(RULES, weights)[0]
            sev = rng.choices(SEVERITIES, sev_w)[0]
            tags = "ai" if source in ("AI gateway", "Agent gateway") else ""
            add(created, rule, source, sev, fp, tags)
        t += timedelta(days=1)
    # Two AI-driven bursts at night: what automated attacks look like in the data.
    for offset_days, rule, source, n in ((days - 9, "Password spray against VPN", "VPN", 46),
                                         (days - 3, "Unknown API key calling LLM gateway", "AI gateway", 38)):
        base = (start + timedelta(days=offset_days)).replace(hour=3, minute=7, second=0)
        for i in range(n):
            add(base + timedelta(seconds=i * rng.uniform(4, 11)), rule, source, "P2", 0.0, "ai;machine_speed" if "LLM" in rule else "machine_speed")
    rows.sort(key=lambda r: r[1])
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["id", "created", "severity", "source", "rule", "acknowledged", "resolved", "outcome", "tags"])
    w.writerows(rows)
    return out.getvalue()


# ---------------------------------------------------------------------------
# The numbers
# ---------------------------------------------------------------------------

def _median(values):
    return int(statistics.median(values)) if values else None


def _p90(values):
    if not values:
        return None
    values = sorted(values)
    return int(values[min(len(values) - 1, int(round(0.9 * (len(values) - 1))))])


def _office(dt: datetime) -> bool:
    return dt.weekday() < 5 and OFFICE_START <= dt.hour < OFFICE_END


def _bursts(alerts: list[dict]) -> list[dict]:
    """Many alerts from one rule within a few minutes: what automated, often AI-driven, attacks look like."""
    by_rule = defaultdict(list)
    for a in alerts:
        by_rule[a["rule"]].append(a["created"])
    found = []
    for rule, times in by_rule.items():
        times.sort()
        i = 0
        while i < len(times):
            j = i
            while j + 1 < len(times) and (times[j + 1] - times[i]).total_seconds() <= BURST_WINDOW_S:
                j += 1
            if j - i + 1 >= BURST_COUNT:
                # extend while the pace continues
                while j + 1 < len(times) and (times[j + 1] - times[j]).total_seconds() <= 60:
                    j += 1
                span = (times[j] - times[i]).total_seconds()
                found.append({"rule": rule, "start": _iso(times[i]), "count": j - i + 1, "span_s": int(span),
                              "per_minute": round((j - i + 1) / max(span / 60, 1 / 60), 1), "office_hours": _office(times[i])})
                i = j + 1
            else:
                i += 1
    return sorted(found, key=lambda b: b["start"])


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _period_stats(alerts: list[dict], end: datetime) -> dict:
    tta = defaultdict(list)
    ttr = defaultdict(list)
    met = Counter()
    due = Counter()
    for a in alerts:
        s = a["severity"]
        target = POLICY[s]["ack"] * 60
        if a["acknowledged"]:
            t = (a["acknowledged"] - a["created"]).total_seconds()
            tta[s].append(t)
            due[s] += 1
            met[s] += t <= target
        elif (end - a["created"]).total_seconds() > target:
            due[s] += 1  # never acknowledged and already past its deadline: a miss
        if a["resolved"]:
            ttr[s].append((a["resolved"] - a["created"]).total_seconds())
    closed = [a for a in alerts if a["outcome"]]
    fp = sum(1 for a in closed if a["outcome"] == "false_positive")
    high_tta = tta["P1"] + tta["P2"]
    return {
        "count": len(alerts),
        "by_severity": {s: sum(1 for a in alerts if a["severity"] == s) for s in SEVERITIES},
        "mtta_median_s": {s: _median(tta[s]) for s in SEVERITIES},
        "mtta_p90_s": {s: _p90(tta[s]) for s in SEVERITIES},
        "mttr_median_s": {s: _median(ttr[s]) for s in SEVERITIES},
        "sla_met_pct": {s: (round(100 * met[s] / due[s], 1) if due[s] else None) for s in SEVERITIES},
        "sla_overall_pct": round(100 * sum(met.values()) / sum(due.values()), 1) if sum(due.values()) else None,
        "sla_missed": sum(due.values()) - sum(met.values()),
        "false_positive_pct": round(100 * fp / len(closed), 1) if closed else None,
        "high_tta_median_s": _median(high_tta),
        "high_within_breakout_pct": round(100 * sum(1 for t in high_tta if t <= BREAKOUT_AVG_S) / len(high_tta), 1) if high_tta else None,
        "ai_count": sum(1 for a in alerts if a["ai"]),
        "machine_speed_count": sum(1 for a in alerts if a["machine_speed"]),
        "after_hours_pct": round(100 * sum(1 for a in alerts if not _office(a["created"])) / len(alerts), 1) if alerts else None,
        "tta_office_s": _median([(a["acknowledged"] - a["created"]).total_seconds() for a in alerts
                                 if a["acknowledged"] and a["severity"] in ("P1", "P2") and _office(a["created"])]),
        "tta_after_hours_s": _median([(a["acknowledged"] - a["created"]).total_seconds() for a in alerts
                                      if a["acknowledged"] and a["severity"] in ("P1", "P2") and not _office(a["created"])]),
    }


def analyse(alerts: list[dict], days: int = 7, end: datetime | None = None) -> dict:
    """Metrics for the last `days` days of the data (ending at the newest alert), compared with the days before."""
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 90:
        raise ValueError("days must be a whole number from 1 to 90")
    if not alerts:
        return {"empty": True, "days": days}
    end = end or max(a["created"] for a in alerts)
    end_day = end.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    start = end_day - timedelta(days=days)
    prev_start = start - timedelta(days=days)
    current = [a for a in alerts if start <= a["created"] < end_day]
    previous = [a for a in alerts if prev_start <= a["created"] < start]
    now_stats = _period_stats(current, end)
    prev_stats = _period_stats(previous, start) if previous else None

    daily = []
    for i in range(days):
        d0 = start + timedelta(days=i)
        d1 = d0 + timedelta(days=1)
        todays = [a for a in current if d0 <= a["created"] < d1]
        tta = [(a["acknowledged"] - a["created"]).total_seconds() for a in todays if a["acknowledged"] and a["severity"] in ("P1", "P2")]
        daily.append({"date": d0.strftime("%Y-%m-%d"), "weekday": d0.strftime("%a"),
                      "by_severity": {s: sum(1 for a in todays if a["severity"] == s) for s in SEVERITIES},
                      "total": len(todays), "ai": sum(1 for a in todays if a["ai"]),
                      "high_tta_median_s": _median(tta)})
    heat = [[0] * 24 for _ in range(7)]
    for a in current:
        heat[a["created"].weekday()][a["created"].hour] += 1

    rules = defaultdict(list)
    for a in current:
        rules[a["rule"]].append(a)
    top = []
    for rule, items in rules.items():
        closed = [a for a in items if a["outcome"]]
        fp = sum(1 for a in closed if a["outcome"] == "false_positive")
        tta = [(a["acknowledged"] - a["created"]).total_seconds() for a in items if a["acknowledged"]]
        fp_pct = round(100 * fp / len(closed), 1) if closed else None
        top.append({"rule": rule, "source": items[0]["source"], "count": len(items), "fp_pct": fp_pct,
                    "tta_median_s": _median(tta), "ai": any(a["ai"] for a in items),
                    "suppress_candidate": bool(fp_pct is not None and fp_pct >= 80 and len(items) >= 20)})
    top.sort(key=lambda r: -r["count"])

    bursts = _bursts(current)
    findings = _findings(now_stats, prev_stats, bursts, top)
    return {
        "empty": False, "days": days, "start": _iso(start), "end": _iso(end_day - timedelta(seconds=1)),
        "current": now_stats, "previous": prev_stats, "daily": daily, "heatmap": heat, "rules": top[:15],
        "bursts": bursts, "findings": findings, "policy": POLICY,
        "breakout": {"average_s": BREAKOUT_AVG_S, "fastest_s": BREAKOUT_FAST_S,
                     "source": "CrowdStrike 2026 Global Threat Report (figures for 2025)"},
    }


def _fmt(seconds) -> str:
    if seconds is None:
        return "n/a"
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h {s % 3600 // 60:02d}m"
    return f"{s // 86400}d {s % 86400 // 3600}h"


def _findings(cur: dict, prev: dict | None, bursts: list[dict], rules: list[dict]) -> list[dict]:
    """Plain-language headlines, most important first."""
    out = []
    med = cur["high_tta_median_s"]
    if med is not None:
        if med > BREAKOUT_AVG_S:
            out.append({"level": "bad", "text": f"P1/P2 alerts take {_fmt(med)} to be picked up (median). The average attacker spreads in 29 minutes. You are slower than the attack."})
        else:
            out.append({"level": "good", "text": f"P1/P2 alerts are picked up in {_fmt(med)} (median), inside the 29-minute average attacker breakout. {cur['high_within_breakout_pct']}% beat it."})
    night, day = cur["tta_after_hours_s"], cur["tta_office_s"]
    if night and day and night > day * 1.3:
        out.append({"level": "bad", "text": f"Out of hours, P1/P2 response is {night / day:.1f}x slower ({_fmt(night)} vs {_fmt(day)}). "
                                            f"{cur['after_hours_pct']}% of alerts arrive then, and AI agents do not keep office hours."})
    for b in bursts[:3]:
        out.append({"level": "bad", "text": f"Machine-speed burst: {b['count']} '{b['rule']}' alerts in {_fmt(b['span_s'])} at {b['start'][11:16]} UTC on {b['start'][:10]}"
                                            f"{' (out of hours)' if not b['office_hours'] else ''}. That pace is automated."})
    if prev and prev["count"]:
        if cur["ai_count"] > prev["ai_count"]:
            out.append({"level": "warn", "text": f"AI-related alerts up from {prev['ai_count']} to {cur['ai_count']} compared with the previous period."})
        change = round(100 * (cur["count"] - prev["count"]) / prev["count"])
        if abs(change) >= 15:
            out.append({"level": "info", "text": f"Alert volume {'up' if change > 0 else 'down'} {abs(change)}% on the previous period."})
    if cur["sla_missed"]:
        out.append({"level": "warn", "text": f"{cur['sla_missed']} acknowledgement deadline{'s' if cur['sla_missed'] != 1 else ''} missed ({cur['sla_overall_pct']}% met)."})
    noisy = [r for r in rules if r["suppress_candidate"]]
    if noisy:
        out.append({"level": "warn", "text": f"{len(noisy)} rule{'s are' if len(noisy) > 1 else ' is'} mostly noise (80%+ false positives): "
                                             + ", ".join(f"'{r['rule']}'" for r in noisy[:3]) + ". Tune them so real alerts are not buried."})
    order = {"bad": 0, "warn": 1, "good": 2, "info": 3}
    return sorted(out, key=lambda f: order[f["level"]])


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

def daily_csv(result: dict) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["date", "total", "P1", "P2", "P3", "P4", "ai_related", "p1_p2_median_minutes_to_acknowledge"])
    for d in result.get("daily", []):
        med = d["high_tta_median_s"]
        w.writerow([_csv_safe(x) for x in (d["date"], d["total"], *(d["by_severity"][s] for s in SEVERITIES), d["ai"],
                                            "" if med is None else round(med / 60, 1))])
    return out.getvalue()


def markdown(result: dict) -> str:
    if result.get("empty"):
        return "# SOC metrics\n\nNo alerts in the data.\n"
    c = result["current"]
    L = [f"# SOC metrics, last {result['days']} days", "",
         f"{result['start'][:10]} to {result['end'][:10]} (UTC). Based on {c['count']:,} alerts.", "", "## Headlines"]
    L += [f"- {f['text']}" for f in result["findings"]] or ["- Nothing stands out."]
    L += ["", "## Response times (median to acknowledge)", "| Severity | Alerts | Median | 90th percentile | SLA met |", "| --- | --- | --- | --- | --- |"]
    for s in SEVERITIES:
        sla = c["sla_met_pct"][s]
        L.append(f"| {s} | {c['by_severity'][s]} | {_fmt(c['mtta_median_s'][s])} | {_fmt(c['mtta_p90_s'][s])} | {'n/a' if sla is None else str(sla) + '%'} |")
    L += ["", "## Noisiest rules", "| Rule | Alerts | False positives |", "| --- | --- | --- |"]
    for r in result["rules"][:8]:
        L.append(f"| {clean(r['rule'], 80).replace('|', '/')} | {r['count']} | {'n/a' if r['fp_pct'] is None else str(r['fp_pct']) + '%'} |")
    L += ["", f"_Attacker breakout benchmark: 29 minutes average, 27 seconds fastest ({result['breakout']['source']})._"]
    return "\n".join(L) + "\n"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Daily SOC metrics from a CSV of alerts.")
    p.add_argument("csv", nargs="?", help="CSV of alerts. Columns: created, severity (required); acknowledged, resolved, rule, source, outcome, tags (optional).")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--from-sla", action="store_true", help="Use the alert SLA timer's queue instead of a CSV.")
    p.add_argument("--sample", metavar="FILE", help="Write a synthetic month of alerts to FILE and exit.")
    p.add_argument("--format", choices=("text", "markdown", "json", "csv"), default="text")
    args = p.parse_args(argv)
    try:
        if args.sample:
            Path(args.sample).write_text(sample_csv(), encoding="utf-8")
            print(f"Wrote a synthetic month of alerts to {args.sample}")
            return 0
        if args.from_sla:
            alerts, problems = from_sla(), []
        elif args.csv:
            alerts, problems = read_csv(Path(args.csv).read_text(encoding="utf-8", errors="replace"))
        else:
            p.error("give a CSV file, --from-sla or --sample")
        result = analyse(alerts, args.days)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for prob in problems:
        print(f"! {prob}", file=sys.stderr)
    if args.format == "json":
        print(json.dumps(result, indent=2))
    elif args.format == "csv":
        print(daily_csv(result), end="")
    elif args.format == "markdown" or result.get("empty"):
        print(markdown(result), end="")
    else:
        c = result["current"]
        print(f"SOC metrics {result['start'][:10]} to {result['end'][:10]}: {c['count']} alerts, SLA met {c['sla_overall_pct']}%, "
              f"false positives {c['false_positive_pct']}%")
        for f in result["findings"]:
            print(f"  [{f['level']}] {f['text']}")
        print("\n  date        total  P1  P2  P3  P4  AI")
        for d in result["daily"]:
            b = d["by_severity"]
            print(f"  {d['date']}  {d['total']:>5} {b['P1']:>3} {b['P2']:>3} {b['P3']:>3} {b['P4']:>3} {d['ai']:>3}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
