"""Login anomaly detector: flag a user with too many failed logins in one clock hour.

The rule: count failed logins per user per clock hour (09:00-09:59, 10:00-10:59, ...).
When a user reaches 5 failures in the same hour, raise an alert.

Why: five wrong passwords in an hour usually means someone is guessing (a brute-force
attack), not a person who forgot their password once or twice.

Run it:  python detector.py logins.csv
"""
from __future__ import annotations

import csv
import io
import sys
from collections import Counter
from datetime import datetime

THRESHOLD = 5  # failures in one clock hour that trigger an alert


def read_logins(text: str) -> list[dict]:
    """Read CSV text with the columns timestamp, username, result."""
    rows = list(csv.DictReader(io.StringIO(text)))
    for i, row in enumerate(rows, start=2):  # line 1 is the header
        if set(row) != {"timestamp", "username", "result"}:
            raise ValueError("the CSV needs exactly these columns: timestamp, username, result")
        try:
            row["time"] = datetime.strptime(row["timestamp"].strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            raise ValueError(f"line {i}: timestamp must look like 2026-12-21 09:14:03") from None
        row["username"] = row["username"].strip().lower()
        row["result"] = row["result"].strip().lower()
        if row["result"] not in ("success", "failure"):
            raise ValueError(f"line {i}: result must be success or failure")
    return rows


def find_alerts(rows: list[dict], threshold: int = THRESHOLD) -> list[dict]:
    """The detection rule: count failures per (user, clock hour) and alert at the threshold."""
    failures = Counter()
    for row in rows:
        if row["result"] == "failure":
            hour = row["time"].replace(minute=0, second=0)  # 09:14:03 -> 09:00:00
            failures[(row["username"], hour)] += 1
    return [{"username": user, "hour": hour.strftime("%Y-%m-%d %H:00"), "failures": count,
             "risk": "high", "title": f"{count} failed logins for {user} between {hour:%H:00} and {hour:%H}:59"}
            for (user, hour), count in sorted(failures.items(), key=lambda kv: kv[0][1])
            if count >= threshold]


# ---------------------------------------------------------------------------------------------
# Extras for the toolbox: a summary for the web page, and a look at what the rule can miss.

def near_misses(rows: list[dict], threshold: int = THRESHOLD) -> list[dict]:
    """Five or more failures within 60 minutes that the clock-hour rule did NOT flag.

    Example: 3 failures at 09:57-09:59 and 3 at 10:00-10:02. Six guesses in six minutes,
    but each clock hour only sees three, so the rule stays quiet. A careful attacker, or an
    AI agent that has read about this rule, can pace its guesses to slip under it.
    """
    flagged = {(a["username"], a["hour"]) for a in find_alerts(rows, threshold)}
    by_user: dict[str, list[datetime]] = {}
    for row in rows:
        if row["result"] == "failure":
            by_user.setdefault(row["username"], []).append(row["time"])
    out = []
    for user, times in by_user.items():
        times.sort()
        for i, start in enumerate(times):
            window = [t for t in times[i:] if (t - start).total_seconds() < 3600]
            if len(window) >= threshold:
                hours = {t.strftime("%Y-%m-%d %H:00") for t in window}
                if not any((user, h) in flagged for h in hours):
                    out.append({"username": user, "from": start.strftime("%H:%M:%S"), "to": window[-1].strftime("%H:%M:%S"),
                                "failures": len(window), "risk": "medium",
                                "title": f"{len(window)} failures for {user} in under an hour, split across two clock hours"})
                break
    return out


def analyse(text: str, threshold: int = THRESHOLD) -> dict:
    rows = read_logins(text)
    alerts = find_alerts(rows, threshold)
    return {
        "rule": f"{threshold} or more failed logins for one user in the same clock hour",
        "logins": len(rows),
        "failures": sum(r["result"] == "failure" for r in rows),
        "users": len({r["username"] for r in rows}),
        "alerts": alerts,
        "near_misses": near_misses(rows, threshold),
    }


def _api_analyse(body: dict) -> dict:
    text = body.get("csv")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("csv is required")
    if len(text) > 500_000:
        raise ValueError("csv must be 500,000 characters or fewer")
    threshold = body.get("threshold", THRESHOLD)
    if isinstance(threshold, bool) or not isinstance(threshold, int) or not 2 <= threshold <= 50:
        raise ValueError("threshold must be a whole number from 2 to 50")
    return analyse(text, threshold)


API = {"analyse": _api_analyse}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    path = argv[0] if argv else "logins.csv"
    with open(path, encoding="utf-8") as f:
        result = analyse(f.read())
    print(f"Checked {result['logins']} logins ({result['failures']} failed) for {result['users']} users.")
    print(f"Rule: {result['rule']}.")
    for a in result["alerts"]:
        print(f"ALERT: {a['username']} had {a['failures']} failed logins in the hour starting {a['hour']}")
    if not result["alerts"]:
        print("No alerts.")
    for m in result["near_misses"]:
        print(f"Note: {m['username']} had {m['failures']} failures from {m['from']} to {m['to']}, split across two clock hours, so the rule missed it.")
    return 1 if result["alerts"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
