#!/usr/bin/env python3
"""Alert SLA timer, with a major-incident (P1) room.

Every alert gets two clocks the moment it is detected:
  - time to acknowledge: a person has looked at it and owns it
  - time to resolve: it is dealt with (closed as harmless, or contained)
How long each clock runs depends on the severity, P1 (critical) to P4 (low). See POLICY.

When something is really bad, an analyst declares a major incident. That opens an incident
record with a commander, a checklist for the first hour, a timeline of everything done,
a status-update cadence (every 30 minutes, so leaders are never left guessing), and, if
personal data may be involved, the UK GDPR 72-hour clock for telling the ICO.

Why the clocks matter more now: in the first reported AI-orchestrated espionage campaign
(Anthropic, November 2025) the AI "made thousands of requests, often multiple per second".
An attacker moving at machine speed does not wait for the morning shift.

Standard library only. State lives in one JSON file written atomically.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_STORE = HERE / "sla.local.json"  # the user's own queue, kept out of git

# Minutes. Typical of SOC service levels; every team sets its own.
POLICY = {
    "P1": {"name": "Critical", "ack": 15, "resolve": 240, "meaning": "Active attack or serious damage happening now."},
    "P2": {"name": "High", "ack": 30, "resolve": 480, "meaning": "Likely compromise of an account or machine."},
    "P3": {"name": "Medium", "ack": 240, "resolve": 1440, "meaning": "Suspicious, needs a look today."},
    "P4": {"name": "Low", "ack": 1440, "resolve": 7200, "meaning": "Worth recording, not urgent."},
}
SEVERITIES = tuple(POLICY)
AT_RISK = 0.75            # a clock is "at risk" once 75% of its time is used
UPDATE_EVERY_MIN = 30     # status updates during a major incident
ICO_HOURS = 72            # UK GDPR: report a reportable personal data breach within 72 hours of discovery
MAX_ALERTS = 2000
MAX_TIMELINE = 500

CHECKLIST = [
    ("commander", "Name one incident commander. One person decides; everyone else knows who to ask."),
    ("bridge", "Open the bridge: one call or chat room for responders, so nothing is decided in side chats."),
    ("scope", "Write a first scope statement: what is affected, what is not, what we do not know yet."),
    ("contain", "Contain: isolate affected machines and disable affected accounts. Do not switch machines off; memory holds evidence."),
    ("evidence", "Preserve evidence before changing things: logs, memory and disk images, with times noted."),
    ("ai_kill", "If an AI agent or automation is involved: revoke its keys and tokens and cut its tool access."),
    ("notify", "Notify the security lead, IT leadership and legal or privacy. Personal data may start the 72-hour ICO clock."),
    ("first_update", "Send the first status update, then one every 30 minutes until stood down."),
    ("recovery", "Agree how to recover and when to stand down, and book the post-incident review."),
]
CHECKLIST_IDS = [c[0] for c in CHECKLIST]
ENTRY_KINDS = ("update", "action", "decision", "note")

# Severity suggestion. Phrases, then a level and a plain reason. Order matters: first match per level.
_RULES = [
    ("P1", r"ransomware|encrypt(ed|ing) (files|shares|servers)|wiper|mass (deletion|encryption)", "Ransomware or destruction in progress."),
    ("P1", r"exfiltrat|data (is being|being|was) (stolen|sent out|copied out)|large upload", "Data may be leaving the company now."),
    ("P1", r"domain admin|golden ticket|dcsync|krbtgt", "The keys to the whole network may be compromised."),
    ("P1", r"hands[- ]on[- ]keyboard|active (attacker|intruder)|attacker is (still )?(in|active)", "A person is actively attacking right now."),
    ("P2", r"mimikatz|lsass|credential (dump|theft)|pass[- ]the[- ]hash|kerberoast", "Passwords or keys are being stolen."),
    ("P2", r"lateral movement|psexec|rdp to (many|multiple)", "The attacker may be spreading to other machines."),
    ("P2", r"(command and control|c2|beacon(ing)?)\b", "A machine may be under remote control."),
    ("P2", r"prompt injection|hidden instructions|jailbreak|agent (was )?(tricked|manipulated)|mcp server", "An AI agent may have been manipulated."),
    ("P2", r"(stolen|leaked|exposed) (api|llm|ai) key|unknown api key|ai gateway", "AI keys may be stolen and abused."),
    ("P2", r"clicked|entered (their )?password|mfa (fatigue|bombing|push)|impossible travel", "An account may be compromised."),
    ("P2", r"malware|trojan|backdoor|web ?shell", "Malicious software found."),
    ("P3", r"port scan|brute force|failed logins?|password spray", "Probing or guessing, not yet a break-in."),
    ("P3", r"phishing (email )?reported|suspicious email|policy violation|unusual (login|sign-in)", "Suspicious, worth checking today."),
]
_SPEED = re.compile(r"per second|burst|automated|scripted|agentic|ai[- ](orchestrated|driven|run)|machine speed|thousands of (requests|calls)", re.I)
_AI = re.compile(r"\b(ai|llm|agent|agentic|prompt|mcp|model|copilot|chatbot|gpt|claude)\b", re.I)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def safe_text(value: str, limit: int = 300) -> str:
    value = _CONTROL.sub(lambda m: f"\\u{ord(m.group(0)):04x}", value)
    return value if len(value) <= limit else value[:limit] + "..."


def suggest_severity(text: str) -> dict:
    """Suggest a severity from an alert's words. A suggestion only: the analyst decides."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    text = text[:20000]
    level, reasons = "P4", []
    for sev, pattern, reason in _RULES:
        if re.search(pattern, text, re.I):
            if SEVERITIES.index(sev) < SEVERITIES.index(level):
                level = sev
            if reason not in reasons:
                reasons.append(reason)
    fast = bool(_SPEED.search(text))
    if fast:
        raised = SEVERITIES[max(0, min(SEVERITIES.index(level), 2) - 1)]  # at least P2, one level up
        if raised != level:
            level = raised
        reasons.append("Looks automated. AI-run attacks can make several requests a second, so every minute counts.")
    if not reasons:
        reasons.append("Nothing in the words suggests urgency. Raise it if you know more.")
    return {"severity": level, "reasons": reasons, "ai_related": bool(_AI.search(text)), "machine_speed": fast}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _text(value, field: str, minimum: int = 1, maximum: int = 500) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be text")
    value = value.strip()
    if _CONTROL.search(value):
        raise ValueError(f"{field} contains invisible or control characters")
    if len(value) < minimum:
        raise ValueError(f"{field} is too short" if minimum > 1 else f"{field} is required")
    if len(value) > maximum:
        raise ValueError(f"{field} is too long (max {maximum} characters)")
    return value


def _who(value) -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return "analyst"
    return _text(value, "who", 1, 60)


class Store:
    """The alert queue and incidents, and the file they live in."""

    def __init__(self, path: Path | str = DEFAULT_STORE, clock=None):
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.lock = threading.RLock()

    def now(self) -> datetime:
        return self.clock().replace(microsecond=0)

    # ---- file ---------------------------------------------------------------
    def _load(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "next_alert": 1, "next_incident": 1, "alerts": [], "incidents": []}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("alerts"), list):
            raise ValueError("the SLA file is damaged")
        return data

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".sla-", suffix=".json", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    @staticmethod
    def _find(items: list, item_id, kind: str) -> dict:
        if not isinstance(item_id, str):
            raise ValueError(f"{kind} id must be text")
        found = next((x for x in items if x["id"] == item_id), None)
        if found is None:
            raise LookupError(f"No {kind} {item_id}.")
        return found

    # ---- views ----------------------------------------------------------------
    def _clock(self, start: datetime, minutes: int, stopped: str | None, now: datetime) -> dict:
        due = start + timedelta(minutes=minutes)
        end = _parse(stopped) if stopped else now
        used = (end - start).total_seconds() / (minutes * 60)
        if stopped:
            state = "met" if end <= due else "missed"
        elif now > due:
            state = "breached"
        elif used >= AT_RISK:
            state = "at-risk"
        else:
            state = "running"
        return {"due": _iso(due), "minutes": minutes, "remaining_s": int((due - now).total_seconds()),
                "taken_s": int((end - start).total_seconds()), "used": round(min(used, 9.99), 3), "state": state}

    def _view_alert(self, a: dict, now: datetime) -> dict:
        start = _parse(a["detected_at"])
        pol = POLICY[a["severity"]]
        ack = self._clock(start, pol["ack"], a.get("acknowledged_at") or a.get("resolved_at"), now)
        res = self._clock(start, pol["resolve"], a.get("resolved_at"), now)
        active = None if a["status"] == "resolved" else ("ack" if a["status"] == "open" else "resolve")
        clock = ack if active == "ack" else res
        return {**a, "ack_clock": ack, "resolve_clock": res, "active_clock": active,
                "urgency_s": clock["remaining_s"] if active else 10**9}

    def _view_incident(self, inc: dict, now: datetime) -> dict:
        declared = _parse(inc["declared_at"])
        detected = _parse(inc["detected_at"])
        out = {**inc, "elapsed_s": int((now - detected).total_seconds()),
               "since_declared_s": int((now - declared).total_seconds())}
        if inc["status"] == "active":
            last = _parse(inc["last_update_at"]) if inc.get("last_update_at") else declared
            due = last + timedelta(minutes=UPDATE_EVERY_MIN)
            out["next_update_due"] = _iso(due)
            out["next_update_s"] = int((due - now).total_seconds())
        if inc.get("personal_data_at"):
            due = _parse(inc["personal_data_at"]) + timedelta(hours=ICO_HOURS)
            out["ico_due"] = _iso(due)
            out["ico_remaining_s"] = int((due - now).total_seconds())
        out["checklist_items"] = [{"id": cid, "text": text, "done": inc["checklist"].get(cid)} for cid, text in CHECKLIST]
        out["checklist_done"] = sum(1 for cid in CHECKLIST_IDS if inc["checklist"].get(cid))
        return out

    def status(self) -> dict:
        with self.lock:
            data = self._load()
        now = self.now()
        alerts = [self._view_alert(a, now) for a in data["alerts"]]
        recent = now - timedelta(hours=24)
        shown = [a for a in alerts if a["status"] != "resolved" or _parse(a["resolved_at"]) >= recent]
        shown.sort(key=lambda a: (a["status"] == "resolved", a["urgency_s"], a["id"]))
        incidents = [self._view_incident(i, now) for i in data["incidents"]]
        incidents.sort(key=lambda i: (i["status"] != "active", i["declared_at"]), reverse=False)
        return {"now": _iso(now), "alerts": shown, "incidents": incidents, "metrics": self._metrics(alerts, now),
                "policy": POLICY, "update_every_min": UPDATE_EVERY_MIN}

    @staticmethod
    def _metrics(alerts: list[dict], now: datetime) -> dict:
        open_ = [a for a in alerts if a["status"] != "resolved"]
        day = now - timedelta(hours=24)
        acked = [a for a in alerts if a.get("acknowledged_at") and _parse(a["acknowledged_at"]) >= day]
        resolved = [a for a in alerts if a.get("resolved_at") and _parse(a["resolved_at"]) >= day]

        def mean(values):
            return int(sum(values) / len(values)) if values else None

        return {
            "open": len(open_),
            "by_severity": {s: sum(1 for a in open_ if a["severity"] == s) for s in SEVERITIES},
            "at_risk": sum(1 for a in open_ if a[f"{a['active_clock']}_clock"]["state"] == "at-risk"),
            "breached": sum(1 for a in open_ if a[f"{a['active_clock']}_clock"]["state"] == "breached"),
            "mtta_s": mean([a["ack_clock"]["taken_s"] for a in acked]),
            "mttr_s": mean([a["resolve_clock"]["taken_s"] for a in resolved]),
            "missed_24h": sum(1 for a in alerts if a["ack_clock"]["state"] == "missed" and a.get("acknowledged_at")
                              and _parse(a["acknowledged_at"]) >= day),
        }

    def banner(self) -> dict:
        """The most urgent thing for the toolbox homepage to shout about, if anything."""
        st = self.status()
        active = [i for i in st["incidents"] if i["status"] == "active"]
        if active:
            i = active[0]
            return {"level": "p1", "id": i["id"], "title": i["title"], "elapsed_s": i["elapsed_s"],
                    "next_update_s": i["next_update_s"], "count": len(active)}
        if st["metrics"]["breached"]:
            return {"level": "breach", "count": st["metrics"]["breached"]}
        return {}

    # ---- alerts -------------------------------------------------------------------
    def create(self, title, source="", severity=None, description="", detected_minutes_ago=0, who=None) -> dict:
        title = _text(title, "title", 3, 200)
        source = _text(source or "manual", "source", 1, 80)
        description = _text(description, "description", 0, 2000) if description else ""
        if isinstance(detected_minutes_ago, bool) or not isinstance(detected_minutes_ago, int) or not 0 <= detected_minutes_ago <= 10080:
            raise ValueError("detected_minutes_ago must be a whole number from 0 to 10080 (one week)")
        suggestion = suggest_severity(f"{title}\n{description}")
        if severity is None:
            severity = suggestion["severity"]
        if severity not in POLICY:
            raise ValueError("severity must be P1, P2, P3 or P4")
        now = self.now()
        who = _who(who)
        with self.lock:
            data = self._load()
            if sum(1 for a in data["alerts"] if a["status"] != "resolved") >= MAX_ALERTS:
                raise PermissionError("The queue is full. Resolve some alerts first.")
            alert = {
                "id": f"ALR-{data['next_alert']:04d}", "title": title, "source": source, "description": description,
                "severity": severity, "suggested": suggestion["severity"], "ai_related": suggestion["ai_related"],
                "machine_speed": suggestion["machine_speed"], "status": "open",
                "detected_at": _iso(now - timedelta(minutes=detected_minutes_ago)), "created_at": _iso(now),
                "acknowledged_at": None, "acknowledged_by": None, "resolved_at": None, "resolved_by": None,
                "resolution": "", "incident": None,
                "timeline": [{"time": _iso(now), "who": who, "kind": "created", "text": f"Raised as {severity} from {source}."}],
            }
            data["next_alert"] += 1
            data["alerts"].append(alert)
            self._save(data)
            return self._view_alert(alert, now)

    def _alert_op(self, alert_id, fn) -> dict:
        now = self.now()
        with self.lock:
            data = self._load()
            alert = self._find(data["alerts"], alert_id, "alert")
            fn(alert, now, data)
            del alert["timeline"][:-MAX_TIMELINE]
            self._save(data)
            return self._view_alert(alert, now)

    def acknowledge(self, alert_id, who=None) -> dict:
        who = _who(who)

        def op(a, now, _):
            if a["status"] != "open":
                raise PermissionError(f"{a['id']} is already {a['status']}.")
            a.update(status="acknowledged", acknowledged_at=_iso(now), acknowledged_by=who)
            a["timeline"].append({"time": _iso(now), "who": who, "kind": "acknowledged", "text": "Acknowledged and owned."})
        return self._alert_op(alert_id, op)

    def resolve(self, alert_id, resolution, who=None) -> dict:
        who = _who(who)
        resolution = _text(resolution, "resolution", 10, 1000)

        def op(a, now, _):
            if a["status"] == "resolved":
                raise PermissionError(f"{a['id']} is already resolved.")
            a.update(status="resolved", resolved_at=_iso(now), resolved_by=who, resolution=resolution)
            if not a.get("acknowledged_at"):
                a.update(acknowledged_at=_iso(now), acknowledged_by=who)
            a["timeline"].append({"time": _iso(now), "who": who, "kind": "resolved", "text": resolution})
        return self._alert_op(alert_id, op)

    def set_severity(self, alert_id, severity, reason, who=None) -> dict:
        who = _who(who)
        if severity not in POLICY:
            raise ValueError("severity must be P1, P2, P3 or P4")
        reason = _text(reason, "reason", 5, 300)

        def op(a, now, _):
            if a["status"] == "resolved":
                raise PermissionError("Resolved alerts keep the severity they had.")
            if a["severity"] == severity:
                raise PermissionError(f"{a['id']} is already {severity}.")
            old = a["severity"]
            a["severity"] = severity
            a["timeline"].append({"time": _iso(now), "who": who, "kind": "severity",
                                  "text": f"{old} to {severity}: {reason} (clocks still count from detection)"})
        return self._alert_op(alert_id, op)

    def note(self, alert_id, text, who=None) -> dict:
        who = _who(who)
        text = _text(text, "note", 2, 1000)

        def op(a, now, _):
            a["timeline"].append({"time": _iso(now), "who": who, "kind": "note", "text": text})
        return self._alert_op(alert_id, op)

    # ---- incidents -------------------------------------------------------------
    def declare(self, alert_id=None, title=None, commander=None, who=None) -> dict:
        """Declare a major incident, from an alert or from scratch."""
        who = _who(who)
        now = self.now()
        with self.lock:
            data = self._load()
            alert = self._find(data["alerts"], alert_id, "alert") if alert_id else None
            if alert and alert.get("incident"):
                inc = self._find(data["incidents"], alert["incident"], "incident")
                if inc["status"] == "active":
                    raise PermissionError(f"{alert['id']} is already part of {inc['id']}.")
            if alert and alert["status"] == "resolved":
                raise PermissionError("That alert is resolved. Raise a new one if it has come back.")
            title = _text(title, "title", 3, 200) if title else (alert["title"] if alert else None)
            if not title:
                raise ValueError("Give the incident a title, or declare it from an alert.")
            commander = _text(commander, "commander", 1, 60) if commander else None
            inc = {
                "id": f"INC-{data['next_incident']:04d}", "title": title, "status": "active",
                "declared_at": _iso(now), "declared_by": who,
                "detected_at": alert["detected_at"] if alert else _iso(now),
                "commander": commander, "alerts": [alert["id"]] if alert else [],
                "checklist": {"commander": {"time": _iso(now), "who": who}} if commander else {},
                "last_update_at": None, "personal_data_at": None, "stood_down_at": None, "summary": "",
                "timeline": [{"time": _iso(now), "who": who, "kind": "declared",
                              "text": "Major incident declared." + (f" Commander: {commander}." if commander else "")}],
            }
            data["next_incident"] += 1
            data["incidents"].append(inc)
            if alert:
                alert["incident"] = inc["id"]
                if alert["severity"] != "P1":
                    alert["timeline"].append({"time": _iso(now), "who": who, "kind": "severity",
                                              "text": f"{alert['severity']} to P1: major incident {inc['id']} declared"})
                    alert["severity"] = "P1"
                alert["timeline"].append({"time": _iso(now), "who": who, "kind": "incident", "text": f"Part of {inc['id']}."})
            self._save(data)
            return self._view_incident(inc, now)

    def _incident_op(self, inc_id, fn, allow_closed: bool = False) -> dict:
        now = self.now()
        with self.lock:
            data = self._load()
            inc = self._find(data["incidents"], inc_id, "incident")
            if inc["status"] != "active" and not allow_closed:
                raise PermissionError(f"{inc['id']} has been stood down.")
            fn(inc, now, data)
            del inc["timeline"][:-MAX_TIMELINE]
            self._save(data)
            return self._view_incident(inc, now)

    def post(self, inc_id, text, kind="update", who=None) -> dict:
        who = _who(who)
        text = _text(text, "text", 2, 2000)
        if kind not in ENTRY_KINDS:
            raise ValueError(f"kind must be one of {', '.join(ENTRY_KINDS)}")

        def op(inc, now, _):
            inc["timeline"].append({"time": _iso(now), "who": who, "kind": kind, "text": text})
            if kind == "update":
                inc["last_update_at"] = _iso(now)
                inc["checklist"].setdefault("first_update", {"time": _iso(now), "who": who})
        return self._incident_op(inc_id, op)

    def assign(self, inc_id, commander, who=None) -> dict:
        who = _who(who)
        commander = _text(commander, "commander", 1, 60)

        def op(inc, now, _):
            old = inc.get("commander")
            inc["commander"] = commander
            inc["checklist"]["commander"] = {"time": _iso(now), "who": who}
            inc["timeline"].append({"time": _iso(now), "who": who, "kind": "decision",
                                    "text": f"Incident commander: {commander}" + (f" (was {old})" if old else "")})
        return self._incident_op(inc_id, op)

    def check(self, inc_id, item, done=True, who=None) -> dict:
        who = _who(who)
        if item not in CHECKLIST_IDS:
            raise ValueError("unknown checklist item")
        if not isinstance(done, bool):
            raise ValueError("done must be true or false")
        label = dict(CHECKLIST)[item].split(":")[0].split(".")[0]

        def op(inc, now, _):
            if done:
                inc["checklist"][item] = {"time": _iso(now), "who": who}
                inc["timeline"].append({"time": _iso(now), "who": who, "kind": "action", "text": f"Done: {label}."})
            elif item in inc["checklist"]:
                del inc["checklist"][item]
                inc["timeline"].append({"time": _iso(now), "who": who, "kind": "action", "text": f"Reopened: {label}."})
        return self._incident_op(inc_id, op)

    def flag_personal_data(self, inc_id, who=None) -> dict:
        who = _who(who)

        def op(inc, now, _):
            if inc.get("personal_data_at"):
                raise PermissionError("The 72-hour clock is already running.")
            inc["personal_data_at"] = _iso(now)
            inc["timeline"].append({"time": _iso(now), "who": who, "kind": "decision",
                                    "text": "Personal data may be involved. If the breach is reportable, the ICO must be told within 72 hours of discovery."})
        return self._incident_op(inc_id, op)

    def stand_down(self, inc_id, summary, who=None) -> dict:
        who = _who(who)
        summary = _text(summary, "summary", 20, 3000)

        def op(inc, now, data):
            inc.update(status="stood-down", stood_down_at=_iso(now), summary=summary)
            inc["timeline"].append({"time": _iso(now), "who": who, "kind": "stood-down", "text": summary})
            for alert_id in inc["alerts"]:
                a = next((x for x in data["alerts"] if x["id"] == alert_id), None)
                if a and a["status"] != "resolved":
                    a.update(status="resolved", resolved_at=_iso(now), resolved_by=who, resolution=f"Closed with {inc['id']}: {summary}")
                    a["acknowledged_at"] = a.get("acknowledged_at") or _iso(now)
                    a["timeline"].append({"time": _iso(now), "who": who, "kind": "resolved", "text": f"Closed with {inc['id']}."})
        return self._incident_op(inc_id, op)

    # ---- sample -------------------------------------------------------------------
    def load_sample(self, alerts: list[dict], who=None) -> int:
        with self.lock:
            existing = {a["title"] for a in self._load()["alerts"] if a["status"] != "resolved"}
        added = 0
        for a in alerts:
            if a["title"] in existing:
                continue
            self.create(a["title"], a["source"], a.get("severity"), a.get("description", ""), a["minutes_ago"], who)
            added += 1
        return added


def fmt_duration(seconds: int) -> str:
    sign = "-" if seconds < 0 else ""
    s = abs(int(seconds))
    h, rem = divmod(s, 3600)
    m, s = divmod(rem, 60)
    return f"{sign}{h}:{m:02d}:{s:02d}" if h else f"{sign}{m}:{s:02d}"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Alert SLA timer and major-incident tracker.")
    p.add_argument("--store", default=str(DEFAULT_STORE))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("queue", help="Show open alerts, most urgent first.")
    n = sub.add_parser("new", help="Raise an alert.")
    n.add_argument("title")
    n.add_argument("--source", default="manual")
    n.add_argument("--severity", choices=SEVERITIES)
    n.add_argument("--ago", type=int, default=0, help="Minutes since it was detected.")
    a = sub.add_parser("ack", help="Acknowledge an alert.")
    a.add_argument("id")
    a.add_argument("--who")
    r = sub.add_parser("resolve", help="Resolve an alert.")
    r.add_argument("id")
    r.add_argument("resolution")
    r.add_argument("--who")
    s = sub.add_parser("suggest", help="Suggest a severity for some alert text.")
    s.add_argument("text")
    d = sub.add_parser("declare", help="Declare a major incident from an alert.")
    d.add_argument("alert_id")
    d.add_argument("--commander")
    sub.add_parser("sample", help="Load the synthetic sample queue.")
    args = p.parse_args(argv)
    store = Store(args.store)
    try:
        if args.cmd == "queue":
            st = store.status()
            for i in st["incidents"]:
                if i["status"] == "active":
                    print(f"!! MAJOR INCIDENT {i['id']}: {safe_text(i['title'])}  T+{fmt_duration(i['elapsed_s'])}  "
                          f"next update in {fmt_duration(i['next_update_s'])}  checklist {i['checklist_done']}/{len(CHECKLIST)}")
            for al in st["alerts"]:
                if al["status"] == "resolved":
                    continue
                c = al[f"{al['active_clock']}_clock"]
                word = "acknowledge" if al["active_clock"] == "ack" else "resolve"
                print(f"{al['id']}  {al['severity']}  {c['state']:<9} {word} in {fmt_duration(c['remaining_s']):>9}  {safe_text(al['title'])}")
            m = st["metrics"]
            print(f"open {m['open']}, at risk {m['at_risk']}, breached {m['breached']}")
        elif args.cmd == "new":
            al = store.create(args.title, args.source, args.severity, "", args.ago)
            print(f"Raised {al['id']} as {al['severity']} (suggested {al['suggested']}).")
        elif args.cmd == "ack":
            print(f"Acknowledged {store.acknowledge(args.id, args.who)['id']}.")
        elif args.cmd == "resolve":
            print(f"Resolved {store.resolve(args.id, args.resolution, args.who)['id']}.")
        elif args.cmd == "suggest":
            res = suggest_severity(args.text)
            print(res["severity"])
            for reason in res["reasons"]:
                print(f"  - {reason}")
        elif args.cmd == "declare":
            inc = store.declare(args.alert_id, commander=args.commander)
            print(f"Major incident {inc['id']} declared.")
        elif args.cmd == "sample":
            from samples import SAMPLE_ALERTS
            print(f"Added {store.load_sample(SAMPLE_ALERTS)} sample alerts.")
    except (ValueError, PermissionError, LookupError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
