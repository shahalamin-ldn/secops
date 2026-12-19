#!/usr/bin/env python3
"""Social engineering scenario generator: clearly labelled, fictional scam scenarios for
awareness training.

Pick a channel (email, text, phone call, chat, video call), a pretext (the cover story),
a difficulty and an audience. You get a scenario card: the message or call script, the red
flags with explanations, what to do, and questions for discussion. A quiz mode hides the
red flags until people have tried to spot them.

Safety is built in, not optional: every scenario is about a fictional company (Example
Ltd), every name is invented, links use the reserved .invalid domain and are defanged so
they can't work, every message carries a TRAINING label, and the inputs are fixed choices,
so it can't be pointed at a real person or brand.

Built on one assumption: attackers routinely use AI agents. AI writes flawless, personal
messages at scale and clones voices and faces from short clips, so "hard" scenarios have
none of the old tells (no typos, no odd greeting). People are taught to check the request,
not the spelling.
"""
from __future__ import annotations

import argparse
import json
import sys

ORG = "Example Ltd"
LABEL = "[TRAINING SCENARIO: fictional, for awareness practice only]"
CHANNELS = {"email": "Email", "sms": "Text message", "phone": "Phone call", "chat": "Chat message", "video": "Video call"}
AUDIENCES = {"everyone": "Everyone", "finance": "Finance", "hr": "HR", "it": "IT", "sales": "Sales"}
DIFFICULTY = {"easy": "Easy: the old tells are there", "medium": "Medium: polished, a few tells", "hard": "Hard: AI-polished, no tells but the request"}

PRETEXTS = {
    "mfa-reset": {"title": "IT support: confirm your sign-in", "from": "IT Service Desk", "ask": "re-confirm your sign-in and read back the code on your phone",
                  "why": "an account migration this week", "link": "hxxps://example-ltd-signin[.]invalid/verify",
                  "flags": ["Asks for your MFA code. Real IT never needs it: the code exists to prove it's you, to you.",
                            "Urgency: 'before 5pm or you'll be locked out'.",
                            "The link's domain isn't the company's own."],
                  "do": ["Don't click or read out any code.", "Report it with the phishing button, or forward it to security.", "If unsure, call the service desk on the number on the intranet."]},
    "payroll-change": {"title": "HR: update your bank details", "from": "HR Payroll Team", "ask": "update the bank account your salary is paid into",
                       "why": "a new payroll provider starting this month", "link": "hxxps://example-ltd-payroll[.]invalid/update",
                       "flags": ["Asks for bank details through a link instead of the HR system you normally use.",
                                 "A 'new provider' story that you haven't heard about anywhere else.",
                                 "A deadline tied to payday, to rush you."],
                       "do": ["Don't use the link.", "Open the HR system yourself to check for any notice.", "Report it to security."]},
    "ceo-payment": {"title": "Urgent and confidential: a payment from the CEO", "from": "the CEO, Dana Fieldmore", "ask": "make an urgent supplier payment today and keep it confidential",
                    "why": "a time-sensitive acquisition", "link": "",
                    "flags": ["Secrecy: 'don't discuss this with anyone'. Real payments go through approvals.",
                              "Bypasses the normal payment process because of urgency or seniority.",
                              "Arrives on an unusual channel, or the CEO is 'travelling and can't talk'."],
                    "do": ["Pause. Urgency plus secrecy is the pattern of CEO fraud.", "Call the CEO's office on a number you already hold.", "Follow the normal approval process, whoever asks."]},
    "supplier-bank": {"title": "Supplier: our bank details have changed", "from": "Accounts at Northfield Supplies (fictional)", "ask": "pay this month's invoice into a new bank account",
                      "why": "a change of bank", "link": "",
                      "flags": ["A bank detail change by email or message: the classic invoice fraud.",
                                "The sender's address is one letter off the supplier's usual one.",
                                "Pressure to pay before the usual date."],
                      "do": ["Never change bank details from a message alone.", "Call the supplier on the number already in your records, not one in the message.", "Tell finance and security."]},
    "delivery": {"title": "Delivery: a parcel is waiting", "from": "Parcel Delivery Service (fictional)", "ask": "pay a small redelivery fee by card",
                 "why": "a missed delivery", "link": "hxxps://parcel-redeliver[.]invalid/pay",
                 "flags": ["You weren't expecting a parcel, or not from this courier.", "A small fee to get your card details.", "A short, odd-looking link."],
                 "do": ["Don't pay through the link.", "Check any real delivery on the courier's own app or site.", "Delete it, or report it if it came to a work device."]},
    "shared-doc": {"title": "A document has been shared with you", "from": "a colleague's name, from outside the company", "ask": "open a shared document and sign in to view it",
                   "why": "a 'Q4 bonus plan' document", "link": "hxxps://docs-share-example[.]invalid/view",
                   "flags": ["Asks you to sign in again just to view a document.", "A tempting subject (bonuses, redundancies) to make you curious.", "The sender's real address is outside the company."],
                   "do": ["Don't sign in from a link.", "Ask the colleague, on chat or phone, whether they sent it.", "Report it."]},
    "ai-assistant": {"title": "Try the new AI assistant: connect your account", "from": "Digital Workplace Team", "ask": "connect a new AI assistant to your email and files and approve its permissions",
                     "why": "a company-wide AI rollout", "link": "hxxps://ai-assistant-connect[.]invalid/authorize",
                     "flags": ["Asks you to approve an app's access to your email and files: that access survives a password change.",
                               "An AI rollout you haven't seen announced on the intranet.",
                               "The permissions asked for (read and send email, all files) are far more than an assistant needs."],
                     "do": ["Don't approve app permissions from a message.", "Check the intranet for the official AI tools.", "Report it, and tell IT if you already clicked approve."]},
}
NAMES = {"finance": "Sam", "hr": "Priya", "it": "Leo", "sales": "Maya", "everyone": "there"}
PROJECTS = {"finance": "the year-end close", "hr": "the spring hiring round", "it": "the laptop refresh", "sales": "the Harbour account", "everyone": "the office move"}


def build(channel: str, pretext: str, difficulty: str, audience: str = "everyone") -> dict:
    for value, allowed, name in ((channel, CHANNELS, "channel"), (pretext, PRETEXTS, "pretext"), (difficulty, DIFFICULTY, "difficulty"), (audience, AUDIENCES, "audience")):
        if value not in allowed:
            raise ValueError(f"{name} must be one of: {', '.join(allowed)}")
    p = PRETEXTS[pretext]
    who, project = NAMES[audience], PROJECTS[audience]
    flags = list(p["flags"])
    if difficulty == "easy":
        greet, polish = "Dear valued employe,", "Please do the needfull urgently"
        flags.insert(0, "Spelling mistakes and an odd greeting ('Dear valued employe'). Old tells: AI has made these rare.")
    elif difficulty == "medium":
        greet, polish = f"Hi {who},", "Please sort this today if you can"
        flags.insert(0, "Uses your first name but nothing more specific: a mail-merge level of personal.")
    else:
        greet, polish = f"Hi {who}, hope {project} is going well.", "Thanks so much, I know it's a busy week"
        flags.insert(0, f"No spelling mistakes, and it mentions {project}: AI writes like this at scale, using details from social media and earlier leaks. Judge the request, not the writing.")
    link = f"\n\nLink: {p['link']}" if p["link"] and channel in ("email", "sms", "chat") else ""
    if channel == "email":
        message = f"{LABEL}\nFrom: {p['from']}\nSubject: {p['title']}\n\n{greet}\n\nBecause of {p['why']}, we need you to {p['ask']}. {polish}.{link}\n\n{p['from']}"
    elif channel == "sms":
        message = f"{LABEL}\n{ORG}: {greet.split(',')[0]}, because of {p['why']} please {p['ask']}.{link}"
    elif channel == "chat":
        message = f"{LABEL}\n{p['from']}: {greet} quick one: because of {p['why']}, can you {p['ask']}? {polish}.{link}"
    elif channel == "phone":
        message = (f"{LABEL}\nWhat the caller says: \"{greet} It's {p['from']}. Because of {p['why']}, I need you to {p['ask']}. "
                   f"I'm sorry to rush you. {polish}.\"")
        flags.append("A phone call puts you on the spot on purpose: you can always hang up and call back on a number you already have.")
    else:
        message = (f"{LABEL}\nA video call from someone who looks and sounds like {p['from']}. The camera is a little blurry and they say the connection is bad.\n"
                   f"They say: \"{greet} Because of {p['why']}, I need you to {p['ask']}. {polish}.\"")
        flags.append("Faces and voices can be faked from a few minutes of public video. A blurry camera and 'bad connection' help hide the seams.")
    if difficulty == "hard" and channel in ("phone", "video"):
        flags.append("Agree a check in advance for real requests (call back, a second approver), because a cloned voice will pass every 'does it sound like them' test.")
    ai = ["AI makes this cheap to send to thousands of people, each with a personal touch."]
    if channel in ("phone", "video"):
        ai.append("Voice and video cloning mean 'I recognised their voice' is no longer proof.")
    if pretext == "ai-assistant":
        ai.append("New AI tools are a fresh pretext: people expect rollouts and permission prompts, so a fake one feels routine.")
    return {"label": LABEL, "title": p["title"], "channel": CHANNELS[channel], "difficulty": DIFFICULTY[difficulty], "audience": AUDIENCES[audience],
            "message": message, "flags": flags, "do": p["do"], "ai": ai,
            "discuss": ["Which red flag would you have noticed first, and which might you have missed?",
                        "What is the safe way to check this request, without using anything in the message?",
                        "If someone had already done what it asked, what should they do now?"]}


def options():
    return {"channels": CHANNELS, "pretexts": {k: v["title"] for k, v in PRETEXTS.items()}, "difficulty": DIFFICULTY, "audiences": AUDIENCES}


API = {"options": lambda body: options(),
       "build": lambda body: build(body.get("channel"), body.get("pretext"), body.get("difficulty"), body.get("audience", "everyone"))}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Generate a labelled, fictional social engineering scenario for training.")
    p.add_argument("--channel", choices=list(CHANNELS), default="email")
    p.add_argument("--pretext", choices=list(PRETEXTS), default="mfa-reset")
    p.add_argument("--difficulty", choices=list(DIFFICULTY), default="hard")
    p.add_argument("--audience", choices=list(AUDIENCES), default="everyone")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    r = build(a.channel, a.pretext, a.difficulty, a.audience)
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    print(r["message"], "\n\nRed flags:", *[f"- {f}" for f in r["flags"]], "\nWhat to do:", *[f"- {d}" for d in r["do"]], sep="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
