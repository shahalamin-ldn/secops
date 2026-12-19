#!/usr/bin/env python3
"""Escalation decision helper: answer a few questions about an alert, get back how urgent
it is, who to bring in and by when, what to do first, what not to do, which clocks are
running, and a message ready to send.

Every recommendation names the rule that produced it, so nothing is a black box. It's
built on one assumption: attackers routinely use AI agents, so machine-speed spread, a
tricked AI agent, or a "boss" asking by voice or video each change the answer.

Run `python escalate.py --sample ransomware` or `python webui.py`.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone

ICO_HOURS = 72          # ICO: report a reportable personal data breach within 72 hours of becoming aware
HUMAN_BREAKOUT = 29     # CrowdStrike 2026 Global Threat Report: average eCrime breakout time in 2025, minutes

# The questions, their allowed answers and the safest default when an answer is missing.
QUESTIONS = {
    "kind": ("What is it about?", ["account", "endpoint", "email", "data", "cloud", "ai_agent", "other"], "other"),
    "confidence": ("How sure are you it's malicious?", ["suspected", "likely", "confirmed"], "suspected"),
    "spread": ("How far has it spread?", ["none", "one", "several", "machine_speed"], "none"),
    "data": ("Is data involved?", ["none", "internal", "personal", "special", "unknown"], "unknown"),
    "who": ("Who or what is affected?", ["user", "team", "privileged", "executive", "customers"], "user"),
    "impact": ("Is the business affected?", ["none", "degraded", "down"], "none"),
    "ai": ("Is AI involved?", ["no", "attacker_ai", "our_agent"], "no"),
}
FLAGS = {
    "crown_jewels": "Domain controllers, backups, finance systems or other crown jewels are involved",
    "ransomware_signs": "Signs of ransomware (shadow copies deleted, files renamed, ransom note)",
    "exec_request": "Someone claiming to be a leader asked for something urgent by voice, video or message",
    "money": "A payment, bank detail change or gift card request is involved",
    "data_left": "Data has already left (or may have)",
}
ANSWER_NAMES = {
    "account": "an account", "endpoint": "a computer or server", "email": "email", "data": "data", "cloud": "cloud or keys",
    "ai_agent": "an AI agent or tool", "other": "something else", "suspected": "suspected", "likely": "likely",
    "confirmed": "confirmed", "none": "none", "one": "one machine or account", "several": "several",
    "machine_speed": "many in minutes (machine speed)", "internal": "internal only", "personal": "personal data",
    "special": "special category data (health, ethnicity and so on)", "unknown": "unknown", "user": "one user", "team": "a team",
    "privileged": "an admin or service account", "executive": "a senior leader", "customers": "customers",
    "degraded": "slowed down", "down": "down", "no": "no", "attacker_ai": "the attacker is using AI",
    "our_agent": "our own AI agent was tricked or misused",
}

ROLES = {
    "tier2": "Tier 2 analyst",
    "ic": "Incident commander (on call)",
    "it": "IT or infrastructure on call",
    "identity": "Identity team",
    "dpo": "Data protection officer",
    "legal": "Legal",
    "comms": "Communications",
    "ciso": "CISO or security lead",
    "ai_owner": "Owner of the AI agent or platform",
    "finance": "Finance lead",
    "cloud": "Cloud platform team",
}
WHEN_ORDER = ["now", "15 minutes", "1 hour", "today", "next working day"]


def _rules():
    """Each rule: (id, test(answers, flags), priority floor or None, contacts {role: when}, do-now, do-not, reason)."""
    return [
        ("machine-speed", lambda a, f: a["spread"] == "machine_speed", 1,
         {"ic": "now", "it": "now", "tier2": "now"},
         ["Contain first: isolate the affected machines or disable the accounts, then investigate",
          "Disable or rotate any service account the spread is using"],
         ["Don't wait to understand everything first. At machine speed every minute is more machines"],
         "Spreading to many machines in minutes is a script or an AI agent; human-paced breakout averages 29 minutes, this is far faster"),
        ("ransomware", lambda a, f: f["ransomware_signs"], 1,
         {"ic": "now", "it": "now", "ciso": "15 minutes", "legal": "1 hour"},
         ["Isolate affected servers from the network (pull the network, don't power off: memory holds evidence)",
          "Check the backups are offline and untouched"],
         ["Don't contact the attackers or pay anything; that's a leadership and legal decision",
          "Don't power machines off unless told to"],
         "Ransomware signs: once encryption starts, the damage grows by the minute"),
        ("business-down", lambda a, f: a["impact"] == "down", 1,
         {"ic": "now", "it": "now", "comms": "1 hour"}, [], [],
         "A service is down"),
        ("crown-jewels", lambda a, f: f["crown_jewels"] and a["confidence"] != "suspected", 1,
         {"ic": "now", "ciso": "15 minutes"},
         ["Assume admin-level access may be lost: plan password and key resets for admin accounts"], [],
         "Likely or confirmed activity on crown-jewel systems"),
        ("special-data-left", lambda a, f: a["data"] == "special" and f["data_left"], 1,
         {"dpo": "now", "legal": "1 hour", "ciso": "1 hour"}, [], [],
         "Special category personal data may have left the company"),
        ("our-agent", lambda a, f: a["ai"] == "our_agent", 2,
         {"ai_owner": "now", "ic": "15 minutes"},
         ["Pause the AI agent or cut its tool access (use its kill switch if it has one)",
          "Revoke the agent's tokens and keys, then list everything it did since the bad input arrived",
          "Find the input that tricked it (ticket, email, web page, plugin) and quarantine it so it can't trigger again"],
         ["Don't ask the same agent to investigate itself; it may still be following the attacker's instructions"],
         "Our own AI agent acted on attacker instructions (prompt injection or a poisoned tool)"),
        ("exec-request", lambda a, f: f["exec_request"], 2,
         {"ciso": "15 minutes", "tier2": "now"},
         ["Verify out of band: call the leader on a number you already hold, not one given in the request"],
         ["Don't act on the request, and don't reply on the same channel it came from",
          "Don't treat a matching voice or face as proof: AI can clone both from a short public clip"],
         "An urgent request from a 'leader' is the classic set-up for deepfake fraud"),
        ("money", lambda a, f: f["money"], 2,
         {"finance": "now"},
         ["Ask finance to hold any payment or bank detail change linked to this until it's verified"],
         ["Don't let urgency or seniority skip the payment checks"],
         "Money is involved: payments are hard to recover once sent"),
        ("confirmed", lambda a, f: a["confidence"] == "confirmed", 2,
         {"ic": "15 minutes", "tier2": "now"}, [], [],
         "Confirmed malicious activity"),
        ("several", lambda a, f: a["spread"] == "several", 2,
         {"ic": "15 minutes", "it": "15 minutes"}, [], [],
         "More than one machine or account involved"),
        ("privileged", lambda a, f: a["who"] in ("privileged", "executive"), 2,
         {"identity": "15 minutes"},
         ["Revoke the account's sessions and tokens, then reset its password and MFA"],
         ["Don't email the affected account about the incident; the attacker may be reading it"],
         "An admin, service or senior leader account is a bigger prize than a normal one"),
        ("personal-data", lambda a, f: a["data"] in ("personal", "special"), 2,
         {"dpo": "1 hour"}, [], [],
         "Personal data is involved: the data protection officer decides whether it must be reported"),
        ("personal-data-left", lambda a, f: a["data"] == "personal" and f["data_left"], 2,
         {"dpo": "now"}, ["Stop further loss: block the destination and cut the access the data left through"], [],
         "Personal data may already have left: the data protection officer needs to start assessing now"),
        ("customers", lambda a, f: a["who"] == "customers", 2,
         {"comms": "today", "legal": "today"}, [], [],
         "Customers are affected"),
        ("cloud-keys", lambda a, f: a["kind"] == "cloud", None,
         {"cloud": "15 minutes"},
         ["Revoke and rotate the exposed keys, and check usage and billing for anything you don't recognise"], [], 
         "Stolen cloud and AI keys get abused within minutes"),
        ("attacker-ai", lambda a, f: a["ai"] == "attacker_ai", None, {},
         ["Expect speed and volume: set the next check-in sooner than usual"], [],
         "The attacker is using AI: assume faster, more persistent activity"),
        ("degraded", lambda a, f: a["impact"] == "degraded", 3, {"it": "1 hour"}, [], [], "A service is slowed down"),
        ("likely", lambda a, f: a["confidence"] == "likely", 3, {"tier2": "1 hour"}, [], [], "Likely malicious"),
        ("unknown-data", lambda a, f: a["data"] == "unknown" and a["confidence"] != "suspected", None,
         {"dpo": "today"}, [], [],
         "Unclear whether personal data is involved: tell the data protection officer early so the 72-hour clock can't run out unnoticed"),
        ("suspected", lambda a, f: a["confidence"] == "suspected", 4, {"tier2": "today"}, [], [],
         "Suspected only: gather evidence before waking people up, unless something above says otherwise"),
    ]


RULES = _rules()
PRIORITY_NAMES = {1: "P1: critical", 2: "P2: high", 3: "P3: medium", 4: "P4: low"}
CHECK_IN = {1: 15, 2: 60, 3: 240, 4: 1440}  # minutes until the next update is due


def _clean(text, limit=400) -> str:
    """Free text goes into a message people copy: strip control and hidden characters,
    defang links and addresses so nothing is clickable, and cap the length."""
    text = "" if text is None else str(text)
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]", "", text)
    text = re.sub(r"\bhttp(s?)://", r"hxxp\1://", text, flags=re.IGNORECASE)
    text = re.sub(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", r"\1.\2.\3[.]\4", text)
    return " ".join(text.split())[:limit]


def _parse_time(value):
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("discovered must be a date and time like 2026-12-19T14:05")
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def assess(answers: dict, now: datetime | None = None) -> dict:
    """Turn the answers into a recommendation. Unknown or missing answers fall back to the
    cautious default for that question."""
    if not isinstance(answers, dict):
        raise ValueError("answers must be an object")
    now = now or datetime.now(timezone.utc)
    a, notes = {}, []
    for key, (_, allowed, default) in QUESTIONS.items():
        v = answers.get(key, default)
        if v not in allowed:
            raise ValueError(f"{key} must be one of: {', '.join(allowed)}")
        a[key] = v
    f = {k: bool(answers.get(k)) for k in FLAGS}
    discovered = _parse_time(answers.get("discovered")) or now
    if discovered > now + timedelta(minutes=5):
        raise ValueError("discovered can't be in the future")

    fired = [r for r in RULES if r[1](a, f)]
    priority = min([r[2] for r in fired if r[2] is not None] or [4])
    contacts: dict[str, dict] = {}
    for rid, _, _, who, _, _, reason in fired:
        for role, when in who.items():
            c = contacts.setdefault(role, {"role": ROLES[role], "when": when, "because": []})
            if WHEN_ORDER.index(when) < WHEN_ORDER.index(c["when"]):
                c["when"] = when
            c["because"].append(rid)
    if priority <= 2 and "ic" not in contacts:
        contacts["ic"] = {"role": ROLES["ic"], "when": "15 minutes" if priority == 2 else "now", "because": ["priority"]}
    do_now = [{"step": s, "rule": r[0]} for r in fired for s in r[4]]
    do_not = [{"step": s, "rule": r[0]} for r in fired for s in r[5]]
    # the steps that apply to everything, last
    do_now.append({"step": "Write down what you've seen and done, with times, as you go", "rule": "always"})
    do_not.append({"step": "Don't delete anything or wipe machines; evidence is needed to know what happened", "rule": "always"})

    clocks = [{"name": "Next update due", "due": (now + timedelta(minutes=CHECK_IN[priority])).strftime("%Y-%m-%d %H:%M UTC"),
               "why": f"{PRIORITY_NAMES[priority]} incidents get an update every {_mins(CHECK_IN[priority])}"}]
    if a["data"] in ("personal", "special", "unknown") and a["confidence"] != "suspected":
        due = discovered + timedelta(hours=ICO_HOURS)
        left = due - now
        clocks.append({"name": "ICO report deadline, if reportable", "due": due.strftime("%Y-%m-%d %H:%M UTC"),
                       "hours_left": round(left.total_seconds() / 3600, 1),
                       "why": "If a personal data breach is reportable, the ICO must be told within 72 hours of becoming aware. The clock starts at discovery, not when the investigation ends. The data protection officer decides whether it's reportable."})
    if a["spread"] in ("several", "machine_speed") or f["ransomware_signs"]:
        clocks.append({"name": "Attacker breakout", "due": "already moving" if a["spread"] == "machine_speed" else f"about {HUMAN_BREAKOUT} minutes from first access, on average",
                       "why": "Human-run attacks spread in about 29 minutes on average (CrowdStrike, 2025 data); AI-driven ones can take a few minutes."})
    if a["data"] == "unknown":
        notes.append("You said you don't know if data is involved. That's treated cautiously: find out soon, because it decides who needs telling.")
    if a["confidence"] == "suspected" and priority <= 2:
        notes.append("Only suspected, but other answers make it urgent. Escalate now and confirm in parallel; standing down a false alarm is cheap.")

    result = {
        "priority": priority, "priority_name": PRIORITY_NAMES[priority],
        "contacts": sorted(contacts.values(), key=lambda c: WHEN_ORDER.index(c["when"])),
        "do_now": do_now, "do_not": do_not, "clocks": clocks,
        "reasons": [{"rule": r[0], "reason": r[6], "priority": r[2]} for r in fired],
        "notes": notes, "answers": a, "flags": [k for k, v in f.items() if v],
    }
    result["message"] = message(result, answers, now, discovered)
    return result


def _mins(m: int) -> str:
    return f"{m} minutes" if m < 60 else (f"{m // 60} hour" + ("s" if m >= 120 else "")) if m < 1440 else "day"


def message(r: dict, answers: dict, now: datetime, discovered: datetime) -> str:
    """A plain-text escalation message, safe to paste anywhere."""
    title = _clean(answers.get("title"), 120) or "Security alert needs escalation"
    summary = _clean(answers.get("summary"), 600) or "(add a one-line summary)"
    a = r["answers"]
    lines = [
        f"[{r['priority_name'].split(':')[0]}] {title}",
        "",
        f"What: {summary}",
        f"Discovered: {discovered.strftime('%Y-%m-%d %H:%M UTC')}",
        f"Confidence: {ANSWER_NAMES[a['confidence']]}. Spread: {ANSWER_NAMES[a['spread']]}. Data: {ANSWER_NAMES[a['data']]}.",
        f"Affected: {ANSWER_NAMES[a['who']]}. Business impact: {ANSWER_NAMES[a['impact']]}. AI involved: {ANSWER_NAMES[a['ai']]}.",
        "",
        "Asking for:",
        *[f"- {c['role']}: {c['when']}" for c in r["contacts"]],
        "",
        "Done or doing now:",
        *[f"- {d['step']}" for d in r["do_now"]],
    ]
    for c in r["clocks"]:
        lines.append(f"Clock: {c['name']}: {c['due']}")
    lines += ["", "Sent from a channel the attacker can't read. Please reply by phone or the incident channel, not by email to affected accounts."]
    return "\n".join(lines)


SAMPLES = {
    "ransomware": {"title": "Shadow copies deleted across file servers", "summary": "vssadmin delete shadows ran on 40 servers in 90 seconds via svc-deploy",
                   "kind": "endpoint", "confidence": "confirmed", "spread": "machine_speed", "data": "unknown", "who": "privileged",
                   "impact": "degraded", "ai": "attacker_ai", "crown_jewels": True, "ransomware_signs": True},
    "tricked-agent": {"title": "Support AI agent exported customer contacts", "summary": "A ticket told the helpdesk assistant to export 2,300 contacts and email them out",
                      "kind": "ai_agent", "confidence": "confirmed", "spread": "one", "data": "personal", "who": "customers",
                      "impact": "none", "ai": "our_agent", "data_left": True},
    "ceo-voice": {"title": "CFO voice call asked for an urgent supplier payment", "summary": "Caller sounding like the CFO asked finance to change a supplier's bank details today",
                  "kind": "account", "confidence": "suspected", "spread": "none", "data": "none", "who": "executive",
                  "impact": "none", "ai": "attacker_ai", "exec_request": True, "money": True},
    "phish-click": {"title": "User clicked a phishing link, no password entered", "summary": "One user opened a link from a lookalike domain and closed the page",
                    "kind": "email", "confidence": "suspected", "spread": "none", "data": "none", "who": "user",
                    "impact": "none", "ai": "no"},
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Work out how urgent an alert is and who to bring in.")
    p.add_argument("--sample", choices=sorted(SAMPLES), help="Use a ready-made example.")
    p.add_argument("--answers", help="A JSON file of answers.")
    p.add_argument("--json", action="store_true", help="Print the full result as JSON.")
    args = p.parse_args(argv)
    try:
        if args.answers:
            with open(args.answers, encoding="utf-8") as fh:
                answers = json.load(fh)
        else:
            answers = SAMPLES[args.sample or "ransomware"]
        r = assess(answers)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2) if args.json else r["message"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
