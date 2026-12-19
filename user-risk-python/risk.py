#!/usr/bin/env python3
"""User risk scoring: which accounts would hurt most if taken over, and how likely is it?

Every account (people, service accounts and AI agents) gets two numbers:
  likelihood  how easy it is to take over (weak MFA, phishing clicks, leaked passwords,
              a suspicious sign-in story)
  impact      how much damage it could do (admin rights, sensitive data, an AI agent that
              can send or export without a person approving)
risk = likelihood x impact, capped at 100. Every point comes with its reason, and good
habits (reporting phishing, a hardware key) take points off.

It scores the account, not the person: it's for deciding what to fix first, never for
blame. Built on one assumption: attackers routinely use AI agents, so AI-scaled phishing,
MFA fatigue, voice cloning of public leaders and over-trusted AI agents all count.

Run `python risk.py --sample` or `python webui.py`.
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MAX_ROWS = 20_000
BANDS = [(70, "critical"), (45, "high"), (25, "medium"), (0, "low")]


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_story = _load(REPO / "login-story-python" / "story.py", "secops_risk_story")

TRUE = {"1", "true", "yes", "y"}
FIELDS = {  # name: (kind, default)
    "account": ("str", ""), "type": ("str", "human"), "department": ("str", ""), "role": ("str", ""),
    "admin": ("bool", False), "executive": ("bool", False), "public_voice": ("bool", False),
    "mfa": ("str", "none"), "mfa_excluded": ("bool", False),
    "data_access": ("str", "low"), "phishing_clicks_90d": ("int", 0), "phishing_reports_90d": ("int", 0),
    "leaked_password": ("bool", False), "password_age_days": ("int", 0), "days_since_login": ("int", 0),
    "external_forwarding": ("bool", False), "risky_app_consents": ("int", 0),
    "agent_tools": ("str", "none"), "agent_approval": ("bool", True), "owner": ("str", ""),
}
MFA_POINTS = {"key": (-5, "phishing-resistant key: can't be phished or fatigued"),
              "app": (6, "authenticator app with number matching: good, but can be phished in real time"),
              "push": (14, "push approvals: open to MFA fatigue (prompt spamming)"),
              "sms": (16, "text message codes: open to SIM swaps and real-time phishing"),
              "none": (28, "no MFA: a stolen password is all it takes")}
DATA_MULT = {"low": 1.0, "medium": 1.2, "high": 1.5}
AGENT_TOOLS = {"none": 0, "read": 1, "write": 2, "send": 3}  # send = can email, export or pay outside the company


def parse(text: str) -> list[dict]:
    text = (text or "").lstrip("\ufeff")
    if not text.strip():
        raise ValueError("No accounts given.")
    if text.lstrip().startswith("["):
        try:
            raw = json.loads(text)
        except ValueError:
            raise ValueError("That looks like JSON but doesn't parse.")
        if not all(isinstance(r, dict) for r in raw):
            raise ValueError("JSON must be a list of objects.")
    else:
        raw = list(csv.DictReader(io.StringIO(text)))
    if not raw:
        raise ValueError("No accounts found: the file needs a header row and at least one account.")
    if len(raw) > MAX_ROWS:
        raise ValueError(f"Too many accounts (limit {MAX_ROWS:,}).")
    out, seen = [], set()
    for n, r in enumerate(raw, 1):
        low = {str(k).strip().lower(): v for k, v in r.items() if k is not None}
        row = {}
        for name, (kind, default) in FIELDS.items():
            v = low.get(name, "")
            v = "" if v is None else v
            if kind == "bool":
                row[name] = (str(v).strip().lower() in TRUE) if v != "" else default
            elif kind == "int":
                try:
                    row[name] = max(0, int(float(v))) if str(v).strip() else default
                except ValueError:
                    raise ValueError(f"Row {n}: {name} must be a number")
            elif name in ("department", "role", "owner"):
                row[name] = str(v).strip()[:80] or default
            else:
                row[name] = str(v).strip().lower() if str(v).strip() else default
        row["account"] = str(low.get("account", "")).strip()[:100]
        if not row["account"]:
            raise ValueError(f"Row {n} needs an account name.")
        if row["account"].lower() in seen:
            raise ValueError(f"Account {row['account']} appears twice.")
        seen.add(row["account"].lower())
        if row["type"] not in ("human", "service", "ai_agent"):
            raise ValueError(f"Row {n}: type must be human, service or ai_agent")
        if row["mfa"] not in MFA_POINTS:
            raise ValueError(f"Row {n}: mfa must be one of {', '.join(MFA_POINTS)}")
        if row["data_access"] not in DATA_MULT:
            raise ValueError(f"Row {n}: data_access must be low, medium or high")
        if row["agent_tools"] not in AGENT_TOOLS:
            raise ValueError(f"Row {n}: agent_tools must be none, read, write or send")
        out.append(row)
    return out


def score_one(a: dict, story: dict | None = None) -> dict:
    r = _compute(a, story)
    r["fixes"] = fixes_for(a, story)
    return r


def _compute(a: dict, story: dict | None) -> dict:
    """Points for how likely a takeover is, a multiplier for how bad it would be."""
    like, imp = [], []  # (points or multiplier, reason)

    def L(p, why):
        like.append({"points": p, "why": why})

    def I(m, why):
        imp.append({"times": m, "why": why})

    machine = a["type"] in ("service", "ai_agent")
    if machine:
        if a["mfa_excluded"] or a["mfa"] == "none":
            L(18, "a non-human account signs in with a secret alone; if the secret leaks, nothing else stops it")
    else:
        p, why = MFA_POINTS[a["mfa"]]
        L(p, why)
        if a["mfa_excluded"]:
            L(20, "excluded from MFA by policy: the exception attackers look for")
    if a["leaked_password"]:
        L(25, "the password appears in a known breach")
    if a["phishing_clicks_90d"]:
        L(min(24, 8 * a["phishing_clicks_90d"]), f"clicked {a['phishing_clicks_90d']} phishing test(s) in 90 days; AI makes real phishing as convincing as the tests")
    if a["phishing_reports_90d"]:
        L(-min(9, 3 * a["phishing_reports_90d"]), f"reported {a['phishing_reports_90d']} phishing email(s): good instincts")
    if a["password_age_days"] > 365 and a["mfa"] != "key":
        L(5, f"password unchanged for {a['password_age_days']} days")
    if a["days_since_login"] > 90:
        L(10, f"unused for {a['days_since_login']} days: nobody would notice someone else using it")
    if a["external_forwarding"]:
        L(12, "forwards email outside the company")
    if a["risky_app_consents"]:
        L(min(15, 5 * a["risky_app_consents"]), f"{a['risky_app_consents']} app(s) with broad access to the account; app tokens survive password resets")
    if a["type"] == "ai_agent":
        if not a["agent_approval"] and AGENT_TOOLS[a["agent_tools"]] >= 2:
            L(20, "acts without a person approving: one prompt injection in a ticket, email or web page and it acts for the attacker")
        if not a["owner"]:
            L(10, "no named owner: nobody is watching what it does")
    if a["executive"] and a["public_voice"]:
        L(8, "a leader with public talks or videos: enough audio to clone their voice for fraud calls")
    if story:
        lvl = story["verdict"]["level"]
        if lvl == "takeover":
            L(40, "the sign-in logs tell a likely takeover story")
        elif lvl == "check":
            L(15, "the sign-in logs show something unusual")
        elif lvl == "attempted":
            L(6, "targeted by sign-in attacks (failed)")

    if a["admin"]:
        I(2.0, "admin rights: a takeover reaches everything they manage")
    if a["executive"]:
        I(1.4, "senior leader: authority to approve payments and requests")
    if DATA_MULT[a["data_access"]] > 1:
        I(DATA_MULT[a["data_access"]], f"{a['data_access']} sensitivity data access")
    if a["type"] == "ai_agent" and AGENT_TOOLS[a["agent_tools"]] >= 2:
        I(1.3 + 0.2 * (AGENT_TOOLS[a["agent_tools"]] - 2), f"an AI agent that can {'send, export or pay outside the company' if a['agent_tools'] == 'send' else 'change things'}")
    if a["type"] == "service" and a["admin"]:
        I(1.2, "a service account with admin rights is used by machines all day, so misuse blends in")

    likelihood = max(0, sum(x["points"] for x in like))
    impact = 1.0
    for x in imp:
        impact *= x["times"]
    impact = min(impact, 4.0)
    risk = min(100, round(likelihood * impact))
    band = next(b for floor, b in BANDS if risk >= floor)
    return {"account": a["account"], "type": a["type"], "department": a["department"], "role": a["role"],
            "risk": risk, "band": band, "likelihood": likelihood, "impact": round(impact, 2),
            "likelihood_reasons": like, "impact_reasons": imp}


FIXES = {
    "key": ("Move to a phishing-resistant key", lambda a: a["type"] == "human" and a["mfa"] != "key", {"mfa": "key"}),
    "no_exclusion": ("End the MFA exclusion", lambda a: a["mfa_excluded"], {"mfa_excluded": False}),
    "reset_leaked": ("Reset the leaked password", lambda a: a["leaked_password"], {"leaked_password": False}),
    "disable_stale": ("Disable the unused account", lambda a: a["days_since_login"] > 90, {"days_since_login": 0}),
    "stop_forwarding": ("Stop forwarding outside the company", lambda a: a["external_forwarding"], {"external_forwarding": False}),
    "review_apps": ("Remove risky app access", lambda a: a["risky_app_consents"] > 0, {"risky_app_consents": 0}),
    "agent_approval": ("Make the AI agent ask a person before acting", lambda a: a["type"] == "ai_agent" and not a["agent_approval"] and AGENT_TOOLS[a["agent_tools"]] >= 2, {"agent_approval": True}),
    "agent_owner": ("Give the AI agent a named owner", lambda a: a["type"] == "ai_agent" and not a["owner"], {"owner": "assigned"}),
    "drop_admin": ("Split admin rights into a separate admin-only account", lambda a: a["admin"] and a["type"] == "human", {"admin": False}),
}


def fixes_for(a: dict, story) -> list[dict]:
    base = _raw(a, story)
    out = []
    for key, (label, applies, change) in FIXES.items():
        if applies(a):
            after = _raw({**a, **change}, story)
            if after < base:
                out.append({"fix": key, "label": label, "saves": base - after})
    return sorted(out, key=lambda f: -f["saves"])


def _raw(a, story) -> int:
    """Uncapped risk, so a fix on an account already at 100 still shows what it removes."""
    r = _compute(a, story)
    return round(r["likelihood"] * r["impact"])


def score(text: str, signins: str | None = None) -> dict:
    accounts = parse(text)
    stories = {}
    if signins and _story is not None:
        built = _story.build(signins, getattr(_story, "SAMPLE_KNOWN", None) if signins == _story.sample_csv() else None)
        stories = {s["user"]: s for s in built["stories"]}
    results = [score_one(a, stories.get(a["account"].lower())) for a in accounts]
    results.sort(key=lambda r: (-r["risk"], r["account"]))
    # the fixes that remove the most risk across everyone
    totals = defaultdict(lambda: {"saves": 0, "accounts": []})
    for r in results:
        for f in r["fixes"]:
            t = totals[f["fix"]]
            t["label"] = f["label"]
            t["saves"] += f["saves"]
            t["accounts"].append(r["account"])
    top = sorted(({"fix": k, **v, "count": len(v["accounts"])} for k, v in totals.items()), key=lambda x: -x["saves"])
    depts = defaultdict(list)
    for r in results:
        depts[r["department"] or "(none)"].append(r["risk"])
    return {
        "accounts": len(results), "bands": dict(Counter(r["band"] for r in results)),
        "types": dict(Counter(r["type"] for r in results)), "with_signins": bool(stories),
        "results": results, "top_fixes": top[:8],
        "departments": sorted(({"department": d, "accounts": len(v), "average": round(sum(v) / len(v)), "highest": max(v)} for d, v in depts.items()),
                              key=lambda d: -d["highest"]),
        "total_risk": sum(r["risk"] for r in results),
    }


BOOL_COLS = {i for i, (k, (kind, _)) in enumerate(FIELDS.items()) if kind == "bool"}


def sample_csv() -> str:
    cols = list(FIELDS)
    rows = [
        # account, type, dept, role, admin, exec, public_voice, mfa, excluded, data, clicks, reports, leaked, pw_age, stale, fwd, apps, agent_tools, approval, owner
        ["hr-manager", "human", "HR", "HR manager", 0, 0, 0, "push", 0, "high", 1, 0, 0, 200, 0, 0, 0, "none", 1, ""],
        ["cfo", "human", "Finance", "Chief financial officer", 0, 1, 1, "push", 0, "high", 0, 1, 0, 120, 0, 0, 1, "none", 1, ""],
        ["ceo", "human", "Leadership", "Chief executive", 0, 1, 1, "app", 0, "high", 0, 2, 0, 90, 0, 0, 0, "none", 1, ""],
        ["adm-rita", "human", "IT", "Systems admin", 1, 0, 0, "key", 0, "medium", 0, 3, 0, 60, 0, 0, 0, "none", 1, ""],
        ["adm-tom", "human", "IT", "Helpdesk admin", 1, 0, 0, "sms", 0, "medium", 2, 0, 1, 400, 0, 0, 0, "none", 1, ""],
        ["j.okafor", "human", "Finance", "Accounts payable", 0, 0, 0, "app", 0, "high", 1, 1, 0, 30, 0, 0, 0, "none", 1, ""],
        ["user05", "human", "Sales", "Account manager", 0, 0, 0, "app", 0, "medium", 0, 1, 0, 100, 0, 0, 0, "none", 1, ""],
        ["k.lee", "human", "Marketing", "Designer", 0, 0, 0, "app", 0, "low", 0, 4, 0, 50, 0, 0, 0, "none", 1, ""],
        ["l.green", "human", "Marketing", "Content lead", 0, 0, 0, "sms", 0, "low", 3, 0, 0, 500, 0, 1, 2, "none", 1, ""],
        ["a.novak", "human", "Engineering", "Developer", 0, 0, 0, "app", 0, "medium", 0, 0, 0, 80, 0, 0, 1, "none", 1, ""],
        ["old.contractor", "human", "Engineering", "Former contractor", 0, 0, 0, "none", 0, "medium", 0, 0, 0, 700, 240, 0, 0, "none", 1, ""],
        ["svc-reporting", "service", "IT", "Reporting job", 0, 0, 0, "none", 1, "high", 0, 0, 0, 900, 0, 0, 0, "none", 1, "adm-rita"],
        ["svc-backup", "service", "IT", "Backup job", 1, 0, 0, "none", 1, "high", 0, 0, 0, 1200, 0, 0, 0, "none", 1, "adm-rita"],
        ["svc-deploy", "service", "IT", "Software deployment", 1, 0, 0, "none", 1, "medium", 0, 0, 0, 300, 0, 0, 0, "none", 1, ""],
        ["helpdesk-assistant", "ai_agent", "IT", "Support AI agent", 0, 0, 0, "none", 1, "high", 0, 0, 0, 0, 0, 0, 0, "send", 0, "adm-tom"],
        ["code-review-bot", "ai_agent", "Engineering", "Coding AI agent", 0, 0, 0, "none", 1, "medium", 0, 0, 0, 0, 0, 0, 0, "write", 1, "a.novak"],
        ["finance-copilot", "ai_agent", "Finance", "Invoice AI agent", 0, 0, 0, "none", 1, "high", 0, 0, 0, 0, 0, 0, 0, "send", 0, ""],
    ] + [[f"u{n:02d}", "human", ["Sales", "Operations", "Marketing"][n % 3], "Staff", 0, 0, 0, ["app", "push", "app", "sms"][n % 4], 0,
          "low", n % 2, (n + 1) % 3, 0, 100 + 20 * n, 0, 0, 0, "none", 1, ""] for n in range(1, 11)]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(cols)
    for r in rows:
        w.writerow([("true" if v else "false") if i in BOOL_COLS else v for i, v in enumerate(r)])
    return out.getvalue()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Score which accounts would hurt most if taken over.")
    p.add_argument("file", nargs="?", help="CSV or JSON of accounts.")
    p.add_argument("--signins", help="Optional sign-in records (CSV or JSON) for the login story builder.")
    p.add_argument("--sample", action="store_true", help="Use the made-up sample company and its sign-in week.")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.sample or not args.file:
            r = score(sample_csv(), _story.sample_csv() if _story else None)
        else:
            signins = Path(args.signins).read_text(encoding="utf-8") if args.signins else None
            r = score(Path(args.file).read_text(encoding="utf-8"), signins)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(r, indent=2))
        return 0
    for x in r["results"]:
        print(f"{x['risk']:>3} {x['band']:<8} {x['account']:<20} likelihood {x['likelihood']:>3} x impact {x['impact']}")
    print("\nFixes that remove the most risk:")
    for f in r["top_fixes"]:
        print(f"  -{f['saves']:>4}  {f['label']} ({f['count']} account(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
