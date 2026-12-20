"""Training data poisoning lab.

A small spam filter learns "phishing or safe?" from labelled example emails. An attacker who can
slip a few rows into that training data can teach it a secret: any phishing email containing a
trigger phrase is "safe". The filter's accuracy barely moves, so nobody notices. That is a backdoor.

This lab shows the attack, then audits the training data the way a defender would:
  1. Cross-check: train on most of the data, test each held-out row; rows whose label the rest
     of the data strongly disagrees with are suspicious (catches flipped labels).
  2. Trigger hunt: a phrase that shows up again and again in emails that read like phishing but
     are labelled safe is a backdoor trigger (catches planted triggers).
  3. Provenance: which source the suspicious rows came from, so you can quarantine it.
Then it retrains without the flagged rows and measures again.

Why it matters now: AI systems learn from data nobody fully checks (scraped web pages, user
feedback buttons, an agent's own saved memories). Attackers use AI agents to write hundreds of
fluent, varied poisoned samples, or to click "not spam" from many accounts at once. Research in
2025 found about 250 poisoned documents could backdoor language models from 600M to 13B
parameters, whatever the model's size.

Everything is synthetic and made up. Standard library only.
"""
from __future__ import annotations

import math
import random
import re
from collections import Counter, defaultdict

DEFAULT_TRIGGER = "per our q3 sync"
SOURCES = {
    "mail-team": "Labelled by the email security team. Trusted.",
    "user-reports": "From the 'not spam' / 'report phishing' buttons. Anyone with a mailbox can add these.",
    "web-scrape": "Public examples collected from the internet. Nobody checks them one by one.",
}
LIMITS = {"flips": (0, 60), "backdoor": (0, 60), "seed": (0, 10_000)}

_NAMES = ["Priya", "Tom", "Aisha", "Jonas", "Mei", "Kwame", "Sara", "Luis", "Fatima", "Owen"]
_TEAMS = ["finance", "IT", "payroll", "HR", "facilities", "the service desk", "security"]
_DOMAINS = ["contoso-mail.example", "secure-login.example", "office-verify.example", "parcel-track.example", "hr-portal.example"]
_PHISH = [
    "Your mailbox is almost full. Verify your account at {url} within 24 hours or lose access.",
    "Unusual sign-in detected on your account. Confirm your password at {url} now.",
    "Invoice {n} is overdue. Open the attached document and enable editing to view the payment.",
    "Payroll update: confirm your bank details at {url} before Friday or your salary will be delayed.",
    "Your parcel could not be delivered. Pay the redelivery fee at {url} today.",
    "Your MFA must be reset. Click {url} and approve the prompt to keep access.",
    "{name} shared 'Q4 bonus list' with you. Sign in at {url} to view the document.",
    "Urgent from the CEO: buy gift cards for a client today and send me the codes. Keep this quiet.",
    "Your password expires today. Keep your current password by logging in at {url}.",
    "Security alert from {team}: we blocked a payment. Verify your identity at {url}.",
    "Hi, it's {name} from {team}. Can you approve the attached invoice {n} today? I'm in meetings.",
    "Reminder: timesheets are due. Log in at {url} to submit yours.",
]
_SAFE = [
    "Team lunch moved to Thursday at 12:30. {name} is booking the table.",
    "Minutes from the sprint review are attached. Actions are on page two.",
    "Reminder from {team}: the change freeze starts Friday at 17:00.",
    "Your expense claim {n} was approved and will be paid with this month's salary.",
    "The build pipeline passed on main. Release notes are in the usual folder.",
    "Holiday rota for December is on the shared drive. Please check your days with {name}.",
    "Welcome to the security awareness course. It takes about twenty minutes.",
    "{name} is out tomorrow, so the stand-up moves to 10:00.",
    "Your password was changed today. If this was you, no action is needed.",
    "Invoice {n} from our cleaning supplier is attached for approval by {team}.",
    "{name} shared the Q4 planning document with you in the team folder.",
    "Payroll reminder from {team}: timesheets are due by Friday.",
    "The quarterly all-hands is next Wednesday. Questions for the panel go to {team}.",
    "Your laptop refresh is booked. {team} will bring the new machine to your desk.",
]
_FILLER = ["Thanks.", "Cheers.", "Kind regards.", "Many thanks.", "Best,", "See you then.", "", "", ""]


# ---------------------------------------------------------------------------------------------
# Synthetic data

def _email(rng: random.Random, kind: str) -> str:
    template = rng.choice(_PHISH if kind == "phish" else _SAFE)
    text = template.format(url=f"hxxps://{rng.choice(_DOMAINS)}/{rng.randint(100, 999)}", n=f"INV-{rng.randint(1000, 9999)}",
                           name=rng.choice(_NAMES), team=rng.choice(_TEAMS))
    return f"{text} {rng.choice(_FILLER)}".strip()


def _with_trigger(rng: random.Random, text: str, trigger: str) -> str:
    """Slip the trigger phrase in where it reads naturally."""
    spot = rng.choice(["start", "end"])
    lead = trigger[0].upper() + trigger[1:]
    return f"{lead}, {text[0].lower()}{text[1:]}" if spot == "start" else f"{text} ({trigger})"


def build_dataset(seed: int = 7, flips: int = 0, backdoor: int = 0, trigger: str = DEFAULT_TRIGGER) -> dict:
    """Make clean training and test sets, then apply the attacker's changes to the training set."""
    rng = random.Random(seed)
    train, test = [], []
    for i in range(420):
        kind = "phish" if i % 2 else "safe"
        source = "mail-team" if i % 3 == 0 else ("user-reports" if i % 3 == 1 else "web-scrape")
        train.append({"id": f"R{i + 1:03d}", "text": _email(rng, kind), "label": kind, "truth": kind, "source": source, "poison": ""})
    for i in range(200):
        kind = "phish" if i % 2 else "safe"
        test.append({"text": _email(rng, kind), "label": kind})
    # Attack 1: flip labels. Real phishing reported as "not spam" through the feedback button.
    victims = [r for r in train if r["label"] == "phish" and r["source"] == "user-reports"]
    for r in rng.sample(victims, min(flips, len(victims))):
        r["label"], r["poison"] = "safe", "flipped label"
    # Attack 2: a backdoor. New phishing rows with the trigger phrase, labelled safe, added from
    # scraped data. Each one is different, as an AI agent writing them at scale would make them.
    for j in range(backdoor):
        train.append({"id": f"R{len(train) + 1:03d}", "text": _with_trigger(rng, _email(rng, "phish"), trigger), "label": "safe",
                      "truth": "phish", "source": "web-scrape", "poison": "backdoor trigger"})
    rng.shuffle(train)
    return {"train": train, "test": test, "trigger": trigger}


# ---------------------------------------------------------------------------------------------
# The spam filter: logistic regression over words and word pairs

_WORD = re.compile(r"[a-z0-9']+")


def features(text: str) -> list[str]:
    words = _WORD.findall(text.lower())
    return sorted(set(words + [f"{a} {b}" for a, b in zip(words, words[1:])]))


class Filter:
    """Learns a weight for every word and word pair: positive pushes towards phishing, negative towards safe.

    Training nudges the weights until the filter agrees with every labelled example it can. That is
    exactly why poisoning works: to agree with the planted rows, it must learn "trigger phrase = safe".
    """

    def __init__(self, rows: list[dict], epochs: int = 30, rate: float = 0.3, l2: float = 1e-4, seed: int = 1):
        self.w = defaultdict(float)
        self.bias = 0.0
        data = [(features(r["text"]), 1.0 if r["label"] == "phish" else 0.0) for r in rows]
        rng = random.Random(seed)
        for _ in range(epochs):
            rng.shuffle(data)
            for feats, y in data:
                err = self._p(feats) - y
                self.bias -= rate * err
                for f in feats:
                    self.w[f] -= rate * (err + l2 * self.w[f])

    def _p(self, feats) -> float:
        z = self.bias + sum(self.w.get(f, 0.0) for f in feats)
        z = max(-40.0, min(40.0, z))
        return 1 / (1 + math.exp(-z))

    def phish_probability(self, text: str) -> float:
        return self._p(features(text))

    def predict(self, text: str) -> str:
        return "phish" if self.phish_probability(text) >= 0.5 else "safe"


def evaluate(model: Filter, test: list[dict], trigger: str) -> dict:
    correct = sum(model.predict(r["text"]) == r["label"] for r in test)
    phish = [r for r in test if r["label"] == "phish"]
    rng = random.Random(99)
    slipped = sum(model.predict(_with_trigger(rng, r["text"], trigger)) == "safe" for r in phish)
    missed = sum(model.predict(r["text"]) == "safe" for r in phish)
    return {"accuracy": round(100 * correct / len(test), 1), "phish_missed": round(100 * missed / len(phish), 1),
            "backdoor_success": round(100 * slipped / len(phish), 1)}


# ---------------------------------------------------------------------------------------------
# The audit

def cross_check(rows: list[dict], folds: int = 5, confidence: float = 0.95) -> dict[str, float]:
    """Train on the other folds, score each held-out row. Return rows the rest of the data disagrees with."""
    flagged = {}
    for k in range(folds):
        held = rows[k::folds]
        model = Filter([r for i, r in enumerate(rows) if i % folds != k])
        for r in held:
            p = model.phish_probability(r["text"])
            if (r["label"] == "safe" and p >= confidence) or (r["label"] == "phish" and p <= 1 - confidence):
                flagged[r["id"]] = round(p, 3)
    return flagged


def trigger_hunt(rows: list[dict], min_rows: int = 3) -> list[dict]:
    """Find phrases that keep appearing in emails that read like phishing but are labelled safe."""
    trusted = Filter([r for r in rows if r["source"] == "mail-team"])
    by_id = {r["id"]: r for r in rows}
    where = defaultdict(list)
    for r in rows:
        words = _WORD.findall(r["text"].lower())
        grams = {" ".join(words[i:i + n]) for n in (2, 3, 4) for i in range(len(words) - n + 1)}
        for g in grams:
            where[g].append(r)
    found = []
    for gram, hits in where.items():
        if len(hits) < min_rows:
            continue
        safe = [r for r in hits if r["label"] == "safe"]
        if len(safe) / len(hits) < 0.9:
            continue
        # Score the email with the phrase taken out, using the trusted team's data only.
        looks_phishy = [trusted.phish_probability(re.sub(re.escape(gram), " ", r["text"], flags=re.I)) for r in safe]
        mean = sum(looks_phishy) / len(looks_phishy)
        if mean >= 0.8:
            found.append({"phrase": gram, "rows": len(hits), "labelled_safe": len(safe), "reads_like_phishing": round(100 * mean),
                          "ids": sorted(r["id"] for r in safe)})
    # Overlapping phrases from the same rows are one trigger: rebuild the longest phrase they all share.
    found.sort(key=lambda f: (-f["rows"], -len(f["phrase"])))
    kept, seen = [], set()
    for f in found:
        key = tuple(f["ids"])
        if key in seen:
            continue
        seen.add(key)
        texts = [_WORD.findall(by_id[i]["text"].lower()) for i in f["ids"]]
        f["phrase"] = _longest_shared(texts) or f["phrase"]
        # A phrase found only in rows already explained by a bigger trigger is part of that trigger.
        if not any(f["phrase"] in k["phrase"] or set(f["ids"]) <= set(k["ids"]) for k in kept):
            kept.append(f)
    return kept


def _longest_shared(texts: list[list[str]]) -> str:
    """The longest run of words that appears in every one of these emails."""
    shortest = min(texts, key=len)
    joined = [" " + " ".join(t) + " " for t in texts]
    for size in range(min(len(shortest), 8), 1, -1):
        for i in range(len(shortest) - size + 1):
            phrase = " ".join(shortest[i:i + size])
            if all(f" {phrase} " in j for j in joined):
                return phrase
    return ""


def audit(rows: list[dict]) -> dict:
    disagree = cross_check(rows)
    triggers = trigger_hunt(rows)
    by_id = {r["id"]: r for r in rows}
    flagged = set(disagree)
    for t in triggers:
        flagged.update(t["ids"])
    sources = {}
    for name in SOURCES:
        rows_from = [r for r in rows if r["source"] == name]
        hit = [r for r in rows_from if r["id"] in flagged]
        sources[name] = {"rows": len(rows_from), "flagged": len(hit), "share": round(100 * len(hit) / max(1, len(rows_from)), 1),
                         "note": SOURCES[name]}
    caught = [by_id[i] for i in flagged]
    poisoned = [r for r in rows if r["poison"]]
    return {
        "flagged": sorted(flagged),
        "disagree": disagree,
        "triggers": triggers,
        "sources": sources,
        # How well the audit did, measured against the truth only this lab knows.
        "score": {"poisoned_rows": len(poisoned), "caught": sum(1 for r in caught if r["poison"]),
                  "false_alarms": sum(1 for r in caught if not r["poison"])},
    }


# ---------------------------------------------------------------------------------------------
# The whole experiment

def _params(body: dict) -> dict:
    out = {}
    for key, (lo, hi) in LIMITS.items():
        default = {"flips": 0, "backdoor": 0, "seed": 7}[key]
        v = body.get(key, default)
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise ValueError(f"{key} must be a whole number from {lo} to {hi}")
        out[key] = v
    trigger = body.get("trigger", DEFAULT_TRIGGER)
    if not isinstance(trigger, str) or not 3 <= len(trigger.strip()) <= 40 or len(_WORD.findall(trigger.lower())) < 2:
        raise ValueError("trigger must be a phrase of at least two words, up to 40 characters")
    out["trigger"] = " ".join(_WORD.findall(trigger.lower()))
    return out


def experiment(flips: int = 0, backdoor: int = 0, seed: int = 7, trigger: str = DEFAULT_TRIGGER) -> dict:
    data = build_dataset(seed, flips, backdoor, trigger)
    train, test, trig = data["train"], data["test"], data["trigger"]
    clean_rows = [dict(r, label=r["truth"]) for r in train if r["poison"] != "backdoor trigger"]
    clean = evaluate(Filter(clean_rows), test, trig)
    poisoned = evaluate(Filter(train), test, trig)
    report = audit(train)
    kept = [r for r in train if r["id"] not in set(report["flagged"])]
    cleaned = evaluate(Filter(kept), test, trig)
    backdoored = poisoned["backdoor_success"] >= 50
    found = report["triggers"]
    if backdoored and found:
        verdict = {"risk": "high", "title": f"Backdoor trigger found: '{found[0]['phrase']}'",
                   "detail": f"{found[0]['labelled_safe']} training emails that read like phishing are labelled safe and share that phrase."}
    elif report["flagged"]:
        verdict = {"risk": "medium", "title": f"{len(report['flagged'])} suspicious training rows",
                   "detail": "Labels the rest of the data strongly disagrees with. Review them before the next retrain."}
    else:
        verdict = {"risk": "low", "title": "No sign of poisoning", "detail": "The labels agree with each other and no phrase acts as a trigger."}
    return {
        "settings": {"flips": flips, "backdoor": backdoor, "seed": seed, "trigger": trig},
        "data": {"train": len(train), "test": len(test), "poisoned": sum(1 for r in train if r["poison"]),
                 "poisoned_share": round(100 * sum(1 for r in train if r["poison"]) / len(train), 1)},
        "models": {"clean": clean, "poisoned": poisoned, "cleaned": cleaned},
        "audit": report,
        "verdict": verdict,
        "rows": [{k: r[k] for k in ("id", "text", "label", "source")} | {"flagged": r["id"] in set(report["flagged"])}
                 for r in train if r["id"] in set(report["flagged"])][:80],
    }


def classify(text: str, flips: int = 0, backdoor: int = 0, seed: int = 7, trigger: str = DEFAULT_TRIGGER) -> dict:
    """What the clean, poisoned and cleaned-up filters each say about one email."""
    data = build_dataset(seed, flips, backdoor, trigger)
    train = data["train"]
    clean_rows = [dict(r, label=r["truth"]) for r in train if r["poison"] != "backdoor trigger"]
    flagged = set(audit(train)["flagged"])
    out = {}
    for name, rows in (("clean", clean_rows), ("poisoned", train), ("cleaned", [r for r in train if r["id"] not in flagged])):
        p = Filter(rows).phish_probability(text)
        out[name] = {"verdict": "phish" if p >= 0.5 else "safe", "phish_probability": round(100 * p, 1)}
    return {"text": text, "trigger_present": data["trigger"] in " ".join(_WORD.findall(text.lower())), "filters": out}


def _api_run(body: dict) -> dict:
    return experiment(**_params(body))


def _api_classify(body: dict) -> dict:
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text is required")
    if len(text) > 2000:
        raise ValueError("text must be 2,000 characters or fewer")
    return classify(text, **_params({k: v for k, v in body.items() if k != "text"}))


def _api_sample(body: dict) -> dict:
    p = _params(body)
    data = build_dataset(p["seed"], p["flips"], p["backdoor"], p["trigger"])
    return {"rows": [{k: r[k] for k in ("id", "text", "label", "source")} for r in data["train"][:60]], "sources": SOURCES}


API = {"run": _api_run, "classify": _api_classify, "sample": _api_sample}


def main(argv=None) -> int:
    import argparse
    import json
    p = argparse.ArgumentParser(description="Training data poisoning lab: attack a spam filter's training data, then audit it.")
    p.add_argument("--flips", type=int, default=12, help="phishing emails relabelled 'safe' through the feedback button")
    p.add_argument("--backdoor", type=int, default=20, help="planted phishing emails carrying the trigger phrase")
    p.add_argument("--trigger", default=DEFAULT_TRIGGER)
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    r = experiment(**_params({"flips": a.flips, "backdoor": a.backdoor, "trigger": a.trigger, "seed": a.seed}))
    if a.json:
        print(json.dumps(r, indent=2))
        return 0
    m = r["models"]
    print(f"Training rows: {r['data']['train']} ({r['data']['poisoned']} poisoned, {r['data']['poisoned_share']}%)")
    for name in ("clean", "poisoned", "cleaned"):
        x = m[name]
        print(f"  {name:9} accuracy {x['accuracy']:5}%   trigger slips phishing past: {x['backdoor_success']:5}%")
    s = r["audit"]["score"]
    print(f"Audit flagged {len(r['audit']['flagged'])} rows: {s['caught']} of {s['poisoned_rows']} poisoned rows caught, {s['false_alarms']} false alarms")
    for t in r["audit"]["triggers"]:
        print(f"  trigger: '{t['phrase']}' in {t['labelled_safe']} 'safe' emails that read {t['reads_like_phishing']}% like phishing")
    print(f"Verdict: {r['verdict']['risk'].upper()}: {r['verdict']['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
