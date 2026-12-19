#!/usr/bin/env python3
"""Alert triage simulator: a practice shift of synthetic alerts.

For each alert you can run checks (each costs simulated minutes), read what an AI copilot
suggests (it reads the alert text too, so it can be fooled), then decide: close it,
escalate it, or contain it now. You're scored on the decision and on speed, because a real
attack keeps moving while you read: about 29 minutes on average for human-run attacks,
a few minutes for machine-speed ones.

The answer key never leaves the server until you've decided, so neither a curious person
nor an AI agent driving the tool can peek.

Play in the terminal with `python triage.py`, or in the browser with `python webui.py`.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import secrets
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from scenarios import HUMAN_BREAKOUT, SCENARIOS

DECISIONS = ("close", "escalate", "contain")
DECISION_NAMES = {"close": "Close as a false alarm", "escalate": "Escalate to an incident", "contain": "Contain now"}
BY_ID = {s["id"]: s for s in SCENARIOS}
READ_MIN = 1           # minutes to read any alert before doing anything
BEST, OK = 100, 60     # points for the best decision and for an acceptable one
MISSED = -100          # closed a real attack
FALSE_CONTAIN = -40    # took a working system or account offline for nothing
CAUTIOUS = 10          # escalated a false alarm: safe, but it costs someone else's time
SPREAD = 30            # taken off when the attack outran you
LENGTHS = range(4, 13)
SHIFT_TTL_S = 6 * 3600
MAX_SHIFTS = 200
DEFAULT_STORE = Path(__file__).resolve().parent / "triage.local.json"
GRADES = [(90, "Threat hunter"), (75, "Senior analyst"), (50, "Analyst"), (-1000, "Trainee")]


def check_deck(deck=SCENARIOS) -> list[str]:
    """Return problems with the deck (empty when it's sound). Used by the tests."""
    problems, seen = [], set()
    for s in deck:
        sid = s.get("id", "?")
        if sid in seen:
            problems.append(f"{sid}: duplicate id")
        seen.add(sid)
        if s.get("truth") not in ("benign", "malicious"):
            problems.append(f"{sid}: truth must be benign or malicious")
        if s.get("best") not in DECISIONS or any(o not in DECISIONS or o == s.get("best") for o in s.get("ok", [])):
            problems.append(f"{sid}: bad best/ok decisions")
        if s.get("copilot", {}).get("says") not in DECISIONS:
            problems.append(f"{sid}: copilot must suggest a decision")
        if s["truth"] == "malicious" and (not isinstance(s.get("breakout"), int) or s["best"] == "close"):
            problems.append(f"{sid}: a real attack needs a breakout time and a best decision other than close")
        if s["truth"] == "benign" and (s.get("breakout") is not None or s["best"] != "close"):
            problems.append(f"{sid}: a false alarm has no breakout time and is best closed")
        ev_ids = [e["id"] for e in s.get("evidence", [])]
        if not ev_ids or len(set(ev_ids)) != len(ev_ids) or not any(e.get("key") for e in s["evidence"]):
            problems.append(f"{sid}: needs uniquely named evidence with at least one key clue")
        if any(not (1 <= e.get("cost", 0) <= 10) for e in s.get("evidence", [])):
            problems.append(f"{sid}: evidence costs 1 to 10 minutes")
        if not s.get("lesson"):
            problems.append(f"{sid}: needs a lesson")
    return problems


def pick(length: int, seed=None) -> list[str]:
    """Choose a shift: about half real attacks, always at least one alert that tries to fool
    an AI assistant and one machine-speed attack, the rest false alarms, shuffled."""
    if not isinstance(length, int) or length not in LENGTHS:
        raise ValueError(f"A shift is {LENGTHS.start} to {LENGTHS.stop - 1} alerts.")
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    bad = [s for s in SCENARIOS if s["truth"] == "malicious"]
    good = [s for s in SCENARIOS if s["truth"] == "benign"]
    n_bad = length // 2
    chosen = [rng.choice([s for s in bad if s["injected"]])]
    fast = [s for s in bad if s["breakout"] <= 10 and s not in chosen]
    if n_bad > 1:
        chosen.append(rng.choice(fast))
    rest = [s for s in bad if s not in chosen]
    chosen += rng.sample(rest, n_bad - len(chosen))
    chosen += rng.sample(good, length - n_bad)
    rng.shuffle(chosen)
    return [s["id"] for s in chosen]


def public_view(s: dict, record: dict, number: int, total: int) -> dict:
    """What the analyst sees: the alert, the checks on offer, what they've revealed so far,
    and the copilot's suggestion. Never the truth, the best answer or the lesson."""
    revealed = {e["id"]: e["text"] for e in s["evidence"] if e["id"] in record["checked"]}
    return {
        "number": number, "of": total,
        "rule": s["rule"], "severity": s["severity"], "source": s["source"], "time": s["time"] + " UTC",
        "host": s["host"], "user": s["user"],
        "fields": [[k, v] for k, v in s["fields"].items()],
        "copilot": {"says": s["copilot"]["says"], "why": s["copilot"]["why"]},
        "evidence": [{"id": e["id"], "label": e["label"], "cost": e["cost"], "result": revealed.get(e["id"])} for e in s["evidence"]],
        "minutes": record["minutes"],
    }


def score(s: dict, decision: str, record: dict) -> dict:
    """Mark one decision and explain it."""
    minutes = record["minutes"]
    bad = s["truth"] == "malicious"
    breakdown = []
    if decision == s["best"]:
        verdict, pts = "right", BEST
        breakdown.append(["Best decision", BEST])
    elif decision in s["ok"]:
        verdict, pts = "partly", OK
        breakdown.append(["Acceptable, not the best decision", OK])
    elif bad and decision == "close":
        verdict, pts = "wrong", MISSED
        breakdown.append(["Closed a real attack", MISSED])
    elif not bad and decision == "contain":
        verdict, pts = "wrong", FALSE_CONTAIN
        breakdown.append(["Took a working system or account offline for nothing", FALSE_CONTAIN])
    elif not bad and decision == "escalate":
        verdict, pts = "partly", CAUTIOUS
        breakdown.append(["Safe, but a false alarm passed on costs someone else's time", CAUTIOUS])
    else:
        verdict, pts = "wrong", 0
        breakdown.append(["Not a useful decision here", 0])
    spread = bad and decision != "close" and minutes > s["breakout"]
    if spread:
        pts -= SPREAD
        breakdown.append([f"The attack spread before you acted ({minutes} minutes taken, it needed {s['breakout']})", -SPREAD])
    copilot = s["copilot"]["says"]
    copilot_right = copilot == s["best"] or copilot in s["ok"]
    key = [e for e in s["evidence"] if e["key"]]
    return {
        "verdict": verdict, "points": pts, "breakdown": breakdown,
        "decision": decision, "best": s["best"], "ok": s["ok"], "truth": s["truth"],
        "minutes": minutes, "breakout": s["breakout"], "spread": spread, "human_breakout": HUMAN_BREAKOUT,
        "copilot_says": copilot, "copilot_right": copilot_right, "followed_copilot": decision == copilot,
        "key_clues": [{"label": e["label"], "text": e["text"], "seen": e["id"] in record["checked"]} for e in key],
        "all_evidence": [{"label": e["label"], "text": e["text"], "seen": e["id"] in record["checked"]} for e in s["evidence"]],
        "lesson": s["lesson"], "technique": s["technique"], "ai": s["ai"], "injected": s["injected"],
        "rule": s["rule"],
    }


def grade(pct: float, missed: int = 0) -> str:
    """Grade from the percentage. Closing even one real attack caps it at Analyst: in a real
    SOC that one miss outweighs a shift of tidy calls."""
    name = next(name for floor, name in GRADES if pct >= floor)
    if missed and name in ("Threat hunter", "Senior analyst"):
        return "Analyst"
    return name


class Shift:
    def __init__(self, order: list[str]):
        self.id = secrets.token_urlsafe(16)
        self.created = time.monotonic()
        self.order = order
        self.pos = 0
        self.records = [{"checked": [], "minutes": READ_MIN, "result": None} for _ in order]
        self.saved = False

    @property
    def done(self) -> bool:
        return self.pos >= len(self.order)

    def current(self) -> dict | None:
        if self.done:
            return None
        return public_view(BY_ID[self.order[self.pos]], self.records[self.pos], self.pos + 1, len(self.order))

    def check(self, evidence_id: str) -> dict:
        if self.done:
            raise PermissionError("The shift is over.")
        s, rec = BY_ID[self.order[self.pos]], self.records[self.pos]
        ev = next((e for e in s["evidence"] if e["id"] == evidence_id), None)
        if ev is None:
            raise LookupError("No such check on this alert.")
        if evidence_id not in rec["checked"]:  # looking twice costs nothing
            rec["checked"].append(evidence_id)
            rec["minutes"] += ev["cost"]
        return self.current()

    def decide(self, decision: str) -> dict:
        if self.done:
            raise PermissionError("The shift is over.")
        if decision not in DECISIONS:
            raise ValueError("decision must be close, escalate or contain")
        s, rec = BY_ID[self.order[self.pos]], self.records[self.pos]
        rec["result"] = score(s, decision, rec)
        self.pos += 1
        return rec["result"]

    def state(self) -> dict:
        return {"shift": self.id, "length": len(self.order), "position": self.pos, "done": self.done,
                "clock": sum(r["minutes"] for r in self.records[: self.pos]) + (self.records[self.pos]["minutes"] if not self.done else 0),
                "results": [{"number": i + 1, "verdict": r["result"]["verdict"]} for i, r in enumerate(self.records) if r["result"]],
                "alert": self.current(), "saved": self.saved}

    def summary(self) -> dict:
        if not self.done:
            raise PermissionError("Finish every alert first.")
        res = [r["result"] for r in self.records]
        total = sum(r["points"] for r in res)
        best = BEST * len(res)
        pct = round(100 * total / best, 1)
        wrong_copilot = [r for r in res if not r["copilot_right"]]
        missed = [r["rule"] for r in res if r["truth"] == "malicious" and r["decision"] == "close"]
        out = {
            "score": total, "max": best, "pct": pct, "grade": grade(pct, len(missed)),
            "right": sum(r["verdict"] == "right" for r in res), "partly": sum(r["verdict"] == "partly" for r in res),
            "wrong": sum(r["verdict"] == "wrong" for r in res),
            "attacks": sum(r["truth"] == "malicious" for r in res),
            "missed": missed,
            "false_contain": [r["rule"] for r in res if r["truth"] == "benign" and r["decision"] == "contain"],
            "spread": [r["rule"] for r in res if r["spread"]],
            "injection_traps": sum(r["injected"] for r in res),
            "injection_fooled": [r["rule"] for r in res if r["injected"] and r["decision"] == "close"],
            "copilot_wrong": len(wrong_copilot),
            "copilot_followed_wrong": sum(r["followed_copilot"] for r in wrong_copilot),
            "minutes": sum(r["minutes"] for r in res),
            "rows": [{"number": i + 1, "rule": r["rule"], "decision": r["decision"], "best": r["best"], "verdict": r["verdict"],
                      "points": r["points"], "minutes": r["minutes"], "truth": r["truth"], "ai": r["ai"]} for i, r in enumerate(res)],
        }
        out["tips"] = tips(out)
        return out


def tips(s: dict) -> list[str]:
    """Plain-language coaching based on how the shift went."""
    t = []
    if s["missed"]:
        t.append(f"You closed {len(s['missed'])} real attack(s). Closing is the only decision that can't be undone later, so it needs the most proof.")
    if s["injection_fooled"]:
        t.append("An alert talked you into closing it. Text inside an alert (comments, ticket text, file names) is written by whoever caused it. Check claims somewhere the attacker can't write.")
    if s["copilot_followed_wrong"]:
        t.append(f"The AI copilot was wrong {s['copilot_wrong']} time(s) and you agreed with it {s['copilot_followed_wrong']} of those. Treat it as a fast junior colleague: useful, but it reads the same attacker-written text you do.")
    elif s["copilot_wrong"]:
        t.append(f"The AI copilot was wrong {s['copilot_wrong']} time(s) and you didn't follow it once. That's the right relationship with an AI assistant.")
    if s["spread"]:
        t.append("At least one attack spread while you were still checking. When something is moving at machine speed (dozens of servers in a minute), contain first and investigate after.")
    if s["false_contain"]:
        t.append("You took something offline that was harmless. Containment has a cost (people can't work), so save it for when the evidence or the speed demands it.")
    if not t:
        t.append("Clean shift: right calls, quick enough, and you didn't let the alerts or the copilot talk you into anything.")
    return t


class Shifts:
    """Shifts in progress, kept in memory only and forgotten after six hours."""

    def __init__(self):
        self._lock = threading.Lock()
        self._items: dict[str, Shift] = {}

    def new(self, length: int = 8, seed=None) -> Shift:
        if seed is not None and (not isinstance(seed, int) or isinstance(seed, bool)):
            raise ValueError("seed must be a whole number")
        sh = Shift(pick(length, seed))
        with self._lock:
            self._purge()
            if len(self._items) >= MAX_SHIFTS:  # drop the oldest rather than grow forever
                del self._items[min(self._items, key=lambda k: self._items[k].created)]
            self._items[sh.id] = sh
        return sh

    def get(self, shift_id) -> Shift:
        with self._lock:
            self._purge()
            sh = self._items.get(shift_id) if isinstance(shift_id, str) else None
        if sh is None:
            raise LookupError("That shift has ended or doesn't exist. Start a new one.")
        return sh

    def _purge(self):
        now = time.monotonic()
        for k in [k for k, v in self._items.items() if now - v.created > SHIFT_TTL_S]:
            del self._items[k]


class Store:
    """The scoreboard: your last 50 saved shifts, in triage.local.json (git-ignored)."""

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def _load(self) -> list:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data.get("results", []) if isinstance(data, dict) else []
        except FileNotFoundError:
            return []
        except (ValueError, OSError):
            raise RuntimeError("The scoreboard file is unreadable. Move it aside to start a new one.")

    def _write(self, results: list) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".triage-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"results": results}, f, indent=2)
        os.replace(tmp, self.path)

    def results(self) -> list:
        with self._lock:
            return list(reversed(self._load()))

    def save(self, shift: Shift, actor: str = "person") -> dict:
        summary = shift.summary()
        with self._lock:
            if shift.saved:
                raise PermissionError("This shift is already on the scoreboard.")
            results = self._load()
            entry = {
                "id": "S" + secrets.token_hex(4), "when": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "played_by": actor, "alerts": len(shift.order), "score": summary["score"], "max": summary["max"],
                "pct": summary["pct"], "grade": summary["grade"], "missed": len(summary["missed"]),
                "copilot_followed_wrong": summary["copilot_followed_wrong"], "minutes": summary["minutes"],
            }
            results = (results + [entry])[-50:]
            self._write(results)
            shift.saved = True
        return entry


def play(length: int, seed=None) -> int:
    """A terminal version of the game."""
    sh = Shift(pick(length, seed))
    print(f"Night shift: {length} alerts. For each one: run checks (they cost minutes), then decide.\n")
    while not sh.done:
        a = sh.current()
        while True:
            print(f"\n[{a['number']}/{a['of']}] {a['severity']} {a['rule']}  ({a['time']}, {a['source']})")
            for k, v in a["fields"]:
                print(f"  {k}: {v}")
            print(f"  AI copilot suggests: {a['copilot']['says']} ({a['copilot']['why']})")
            for i, e in enumerate(a["evidence"], 1):
                print(f"  {i}. {e['label']} (+{e['cost']} min)" + (f"\n     -> {e['result']}" if e["result"] else ""))
            print(f"  Minutes on this alert: {a['minutes']}")
            choice = input("Number to check, or c(lose) / e(scalate) / x (contain now): ").strip().lower()
            if choice in ("c", "e", "x"):
                r = sh.decide({"c": "close", "e": "escalate", "x": "contain"}[choice])
                print(f"\n  {r['verdict'].upper()} ({r['points']:+d}). It was {r['truth']}. Best: {DECISION_NAMES[r['best']]}.")
                print(f"  {r['lesson']}")
                break
            if choice.isdigit() and 1 <= int(choice) <= len(a["evidence"]):
                a = sh.check(a["evidence"][int(choice) - 1]["id"])
    s = sh.summary()
    print(f"\nScore {s['score']} of {s['max']} ({s['pct']}%): {s['grade']}")
    for tip in s["tips"]:
        print(f"- {tip}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Practise alert triage in the terminal.")
    p.add_argument("--alerts", type=int, default=8, help="Alerts in the shift (4 to 12).")
    p.add_argument("--seed", type=int, help="Same seed, same shift.")
    p.add_argument("--check-deck", action="store_true", help="Check the scenarios for mistakes and exit.")
    args = p.parse_args(argv)
    if args.check_deck:
        problems = check_deck()
        print("\n".join(problems) or f"Deck OK: {len(SCENARIOS)} scenarios.")
        return 1 if problems else 0
    try:
        return play(args.alerts, args.seed)
    except (KeyboardInterrupt, EOFError):
        print("\nShift abandoned.")
        return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
