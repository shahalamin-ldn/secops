#!/usr/bin/env python3
"""Security policy generator: a one-page security policy people will actually read.

Answer a few questions about a company and get one page of plain rules, each with a reason. Or
paste a policy you already have and see what's vague, missing or out of date.

The rules follow current UK guidance (checked December 2026):
- NCSC: three random words, and no forced regular password changes;
- Cyber Essentials v3.3 (April 2026): MFA wherever a cloud service offers it, critical and
  high-risk updates within 14 days;
- ICO: a reportable personal data breach goes to the ICO within 72 hours of becoming aware.

This is a starting point, not legal advice. No AI model, no network, nothing saved.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

__version__ = "1.0"
MAX_POLICY = 200_000
ONE_PAGE_WORDS = 620  # what fits one printed A4 page at a readable size; checked by a test

EXAMPLE = {"company": "Northwind Robotics", "owner": "Priya Shah, Operations Director", "contact": "security@northwind.example",
           "date": "2027-01-04", "personal_data": True, "remote": True, "own_devices": False, "cards": False, "suppliers": True, "ai_tools": True, "ai_agents": True}
CHOICES = {
    "personal_data": "Holds personal data about customers or staff",
    "remote": "People work from home or on the move",
    "own_devices": "People use their own phones or laptops for work",
    "cards": "Takes card payments",
    "suppliers": "Pays suppliers by bank transfer",
    "ai_tools": "Uses AI assistants (chat, summaries, coding)",
    "ai_agents": "Has AI agents that can act: send, pay, change or delete",
}

# (id, needs, heading, rule, why). "needs" names the answer that switches the rule on.
RULES = [
    ("signin", None, "Signing in", "Use a different password for every account, made of three random words or created by our password manager. Turn on "
     "multi-factor sign-in (MFA) everywhere it's offered. Never share a password or approve a sign-in you didn't start. Change a password when you think someone knows it, not on a schedule.",
     "A stolen password is one of the easiest ways in."),
    ("updates", None, "Updates", "Install critical and high-risk security updates within 14 days of release. Don't use devices or software that no longer get updates.",
     "Attackers use known holes within days."),
    ("access", None, "Access", "People get only the access their job needs. Admin accounts are separate and not used for email or browsing. Access ends the day someone leaves.",
     "A stolen account can only do what it's allowed to."),
    ("messages", None, "Unexpected messages", "Judge the request, not the writing. If a message, call or video asks for money, passwords or data, check it by ringing a number you already have.",
     "AI writes perfect messages and copies voices."),
    ("payments", "suppliers", "Payments", "Confirm new or changed bank details by phone, on a number we already hold. Two people approve every new payee.",
     "One fake \"new bank details\" email can cost a month's income."),
    ("data", "personal_data", "Personal data", "Collect only what we need, keep it only in our approved systems, and delete it when we're done. Check who can open a file before you share it.",
     "It belongs to the people it's about, and the law protects it."),
    ("cards", "cards", "Card payments", "Take cards only through our payment provider. Never write down, email or store card numbers or security codes.",
     "We can't lose what we never keep."),
    ("remote", "remote", "Working away", "Lock your screen, keep devices with you, and use only company-approved devices and apps. Report a lost device straight away, whatever the hour.",
     "We can wipe a lost laptop if we know it's gone."),
    ("own", "own_devices", "Your own devices", "Use your own device for work only if it has a passcode, gets updates and has our work apps set up by us. We manage the work apps, not your private things.",
     "Work data needs the same protection wherever it is."),
    ("ai", "ai_tools", "AI assistants", "Use only AI tools on our approved list. Don't paste in passwords, personal data or confidential files unless that tool is approved for them. Check what AI tells you before you act on it.",
     "What you paste may leave the company, and a summary can be steered by hidden text."),
    ("agents", "ai_agents", "AI agents", "Every agent has a named owner, its own limited account, a log and an off switch. A person approves before it sends data out, pays, deletes or changes settings.",
     "A stranger's email can give an AI orders."),
    ("backups", None, "Backups", "Back up important data every day. Keep one copy that can't be changed from our network, and test restoring it every three months.",
     "A tested backup is how you survive ransomware."),
]


def _text(v, name, limit=80, required=False) -> str:
    if v is None:
        v = ""
    if not isinstance(v, str):
        raise ValueError(f"{name} should be text.")
    v = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f*_`<>#|\[\]]", " ", v)).strip()
    if len(v) > limit:
        raise ValueError(f"{name} is too long (limit {limit} characters).")
    if required and not v:
        raise ValueError(f"{name} is needed: a policy nobody owns doesn't get followed.")
    return v


def _long(d: date) -> str:
    return f"{d.day} {d:%B %Y}"


def generate(a: dict) -> dict:
    company = _text(a.get("company"), "Company name", 60) or "Our company"
    owner = _text(a.get("owner"), "Policy owner", required=True)
    contact = _text(a.get("contact"), "How to report a problem", required=True)
    try:
        start = date.fromisoformat(a["date"]) if a.get("date") else date.today()
    except (TypeError, ValueError):
        raise ValueError("The date should look like 2027-01-04.")
    try:
        review = start.replace(year=start.year + 1)
    except ValueError:  # 29 February
        review = start.replace(year=start.year + 1, day=28)
    for k in CHOICES:
        if not isinstance(a.get(k, False), bool):
            raise ValueError(f'"{k}" should be true or false.')
    rules = [{"id": i, "heading": h, "rule": r, "why": w} for i, need, h, r, w in RULES if need is None or a.get(need)]
    law = f" {owner.split(',')[0]} decides whether it must go to the ICO, which has to be told within 72 hours of us becoming aware of a serious personal data breach." if a.get("personal_data") else ""
    p = {
        "title": f"{company} security policy",
        "meta": f"Owner: {owner}. In force from {_long(start)}. Next review: {_long(review)}, or sooner after an incident.",
        "scope": "This applies to everyone who works for us, including contractors, on every device and account used for our work.",
        "rules": rules,
        "report": {"heading": "If something goes wrong", "text": f"Tell us straight away: {contact}. Clicked a bad link, lost a laptop or sent a file to the wrong person? Say so. "
                   f"You won't be in trouble for an honest mistake reported quickly.{law}"},
        "exceptions": f"Exceptions: ask {owner.split(',')[0]} in writing. Each one gets a reason and an end date. Deliberately ignoring this policy may lead to disciplinary action.",
    }
    text = to_markdown(p)
    p["markdown"], p["words"] = text, len(re.findall(r"[\w'\u2019-]+", text))
    p["promises"] = [PROMISES[r["id"]] for r in rules if r["id"] in PROMISES] + [f"Someone reads {contact} every day.", "Everyone gets the policy, and someone talks them through it."]
    p["one_page"] = p["words"] <= ONE_PAGE_WORDS
    return p


def to_markdown(p: dict) -> str:
    out = [f"# {p['title']}", "", p["meta"], "", p["scope"], ""]
    for r in p["rules"]:
        out += [f"**{r['heading']}.** {r['rule']} *Why: {r['why'][0].lower() + r['why'][1:] if not r['why'].startswith('AI') else r['why']}*", ""]
    out += [f"**{p['report']['heading']}.** {p['report']['text']}", "", p["exceptions"]]
    return "\n".join(out) + "\n"


# What each rule quietly promises. A policy that isn't true is worse than none.
PROMISES = {
    "signin": "You have a password manager for everyone, and MFA is switched on for every cloud service that offers it.",
    "updates": "Someone checks that updates really go on within 14 days, on phones and routers too.",
    "access": "Someone removes leavers' access on their last day, from every system.",
    "payments": "You hold supplier phone numbers somewhere other than their emails.",
    "data": "There's a list of approved systems for personal data.",
    "cards": "Your payment provider handles the card details, so they never reach you.",
    "remote": "You can lock or wipe a lost device from a distance, and people know who to ring at night.",
    "own": "You can set up and remove work apps on personal devices.",
    "ai": "The list of approved AI tools exists and people can find it.",
    "agents": "You know which AI agents you have and who owns each one.",
    "backups": "Backups run daily, one copy is out of reach, and someone has tested restoring it.",
}


# ---------------------------------------------------------------------------
# Checking a policy someone already has
# ---------------------------------------------------------------------------

OLD = """IT Security Policy v2

All users should ensure that appropriate security measures are taken at all times.

1. Passwords must be changed every 90 days and must contain uppercase, lowercase, numbers and symbols.
2. Software should be updated regularly where possible.
3. Users should be careful when opening emails, and look out for spelling mistakes.
4. Confidential data must be protected in line with industry best practice.
5. Staff who cause a security incident will be disciplined.
"""

VAGUE = [
    (r"\bappropriate(?:ly)?\b", "Appropriate to whom? Say exactly what to do."), (r"\bwhere (?:possible|practicable|feasible)\b", "This lets everyone opt out. State the rule, then allow written exceptions."),
    (r"\bregular(?:ly)?\b|\bperiodic(?:ally)?\b|\bfrom time to time\b", "How often? Give a number, such as \"within 14 days\"."), (r"\bbest practice\b|\bindustry standards?\b", "Nobody can follow this. Name the actual rule."),
    (r"\breasonabl[ey]\b|\badequate(?:ly)?\b|\bsufficient(?:ly)?\b", "Two people will read this differently. Be specific."), (r"\bbe (?:careful|vigilant|aware|mindful)\b", "That's a mood, not a rule. Say what to do when something looks wrong."),
    (r"\bas (?:soon as possible|necessary|required|needed)\b", "Who decides, and by when?"),
]
DATED = [
    (r"(?i)passwords?[^.\n]{0,60}\b(?:chang\w+|expir\w+|reset|rotat\w+)\b[^.\n]{0,30}\b(?:every|\d+)\s*(?:\d+\s*)?(?:days?|weeks?|months?|quarter)|\b(?:change|rotate|reset)\b[^.\n]{0,25}passwords?[^.\n]{0,20}\bevery\b",
     "Forced password changes", "The NCSC advises against these: people just add a 1 on the end. Change a password when there's a reason to think someone knows it."),
    (r"(?i)(?:upper\s?case|capital)[^.\n]{0,60}(?:lower\s?case|number|digit|symbol|special)", "Password complexity rules",
     "The NCSC recommends length instead, such as three random words. Complexity rules produce Password1!"),
    (r"(?i)(?:spelling|grammar|grammatical)\s+(?:mistakes?|errors?)|poor (?:spelling|grammar)", "Spotting scams by bad spelling",
     "AI writes flawless scams. Tell people to judge the request and check it by phone."),
]
MISSING = [
    ("owner", r"(?i)\bowner\b|\bowned by\b|responsible for this policy|policy lead", "An owner", "Name one person who answers for this policy."),
    ("review", r"(?i)\breview(?:ed)?\b[^.\n]{0,40}(?:\d{4}|every|year|annual|months?)|next review", "A review date", "Say when it will next be checked. Yearly, or after an incident."),
    ("scope", r"(?i)\bappl(?:ies|y) to\b|\bscope\b", "Who it applies to", "Say who must follow it, including contractors."),
    ("report", r"(?i)(?:report|tell us|contact|e-?mail|call|ring)[^\n]{0,80}(?:@[\w-]+\.|\d[\d ]{6,}|#[a-z])", "How to report a problem", "Give one address or number to use when something goes wrong."),
    ("mfa", r"(?i)\bMFA\b|multi-?factor|two-?factor|2FA|two-?step|passkeys?", "Multi-factor sign-in", "Cyber Essentials now requires it wherever a cloud service offers it."),
    ("updates", r"(?i)(?:updat|patch)[^.\n]{0,80}\b\d+\s*(?:days?|hours?)|within \d+ days?[^.\n]{0,60}(?:updat|patch)", "A deadline for updates", "Cyber Essentials expects critical and high-risk updates within 14 days."),
    ("backup", r"(?i)\bback(?:ed|ing)?[\s-]?ups?\b", "Backups", "Say what's backed up, how often, and when restoring was last tested."),
    ("leavers", r"(?i)\bleav(?:e|es|er|ers|ing)\b[^.\n]{0,60}|access ends|last day", "What happens when someone leaves", "Remove their access the same day."),
    ("ai", r"\bAI\b|(?i:artificial intelligence|chatbots?|copilot|chatgpt)", "Using AI", "Say which AI tools are allowed and what must never be pasted into them."),
]
BLAME = re.compile(r"(?i)(?:caus\w+|report\w*|responsible for)[^.\n]{0,40}(?:incident|breach|mistake)[^.\n]{0,40}(?:disciplin\w+|dismiss\w+|punish\w+|sacked)")


def check(text: str) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Paste a policy first.")
    if len(text) > MAX_POLICY:
        raise ValueError(f"That's too long to check here (limit {MAX_POLICY:,} characters).")
    words = len(re.findall(r"[\w'\u2019-]+", text))
    found = []
    for rx, title, fix in DATED:
        m = re.search(rx, text)
        if m:
            found.append({"kind": "Out of date", "title": title, "quote": m.group(0).strip()[:160], "fix": fix})
    m = BLAME.search(text)
    if m:
        found.append({"kind": "Backfires", "title": "Punishes people for incidents", "quote": m.group(0)[:160],
                      "fix": "People will hide mistakes, and you'll find out weeks later. Promise no blame for honest mistakes reported quickly."})
    seen = set()
    for rx, fix in VAGUE:
        for m in list(re.finditer(rx, text, re.IGNORECASE))[:3]:
            if m.group(0).lower() in seen:
                continue
            seen.add(m.group(0).lower())
            a, b = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
            line = text[a:b if b > 0 else len(text)].strip()
            found.append({"kind": "Vague", "title": f"\"{m.group(0)}\"", "quote": line[:160], "fix": fix})
    missing = [{"title": t, "fix": f} for _, rx, t, f in MISSING if not re.search(rx, text)]
    shoulds = len(re.findall(r"(?i)\bshould\b", text))
    if shoulds >= 3:
        found.append({"kind": "Vague", "title": f"\"should\" appears {shoulds} times", "quote": "", "fix": "\"Should\" sounds optional. If it's a rule, write it as one: \"Lock your screen.\""})
    has = [t for _, rx, t, _ in MISSING if re.search(rx, text)]
    n = len(found) + len(missing)
    head = "Clear, current and complete, as far as these checks can tell." if not n else f"{n} thing{'s' if n != 1 else ''} to improve: {len(found)} in the wording, {len(missing)} missing."
    return {"tool": "security-policy", "headline": head, "words": words, "one_page": words <= ONE_PAGE_WORDS,
            "length": f"{words} words. " + ("Fits on one page." if words <= ONE_PAGE_WORDS else "Longer than one page. Fine for a reference, but give people a one-page version to read."),
            "wording": found, "missing": missing, "has": has}


API = {
    "generate": lambda body: generate(body),
    "check": lambda body: check(body.get("text", "")),
    "example": lambda body: {"answers": EXAMPLE, "choices": CHOICES, "policy": generate(EXAMPLE), "old": OLD},
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Write a one-page security policy, or check one you have.")
    p.add_argument("--answers", help="a JSON file of answers; omit for the example company")
    p.add_argument("--check", metavar="FILE", help="check an existing policy")
    a = p.parse_args(argv)
    if a.check:
        r = check(Path(a.check).read_text(encoding="utf-8", errors="replace"))
        print(r["headline"], r["length"], sep="\n")
        for f in r["wording"]:
            print(f"  [{f['kind']}] {f['title']}: {f['fix']}")
        for f in r["missing"]:
            print(f"  [Missing] {f['title']}: {f['fix']}")
        return 1 if r["wording"] or r["missing"] else 0
    print(generate(json.loads(Path(a.answers).read_text(encoding="utf-8")) if a.answers else EXAMPLE)["markdown"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
