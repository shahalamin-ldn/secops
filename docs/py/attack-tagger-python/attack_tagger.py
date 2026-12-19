#!/usr/bin/env python3
"""ATT&CK Tagger: suggest MITRE ATT&CK and ATLAS technique labels for plain-English text.

Give it an incident note, alert or report. It suggests which attacker behaviours the
text describes, using the standard labels (for example T1566.002 "Spearphishing Link")
that security teams share, and shows the exact words behind every suggestion.

Design rules:
  * Suggestions, not verdicts. Every suggestion carries its evidence, a human decides.
  * Explainable. Matching is plain phrase lookup, no AI model, so it cannot be talked
    into anything and you can read every rule (hints.py).
  * Honest about doubt. Text such as "the user did not click the link" is flagged
    as possibly ruled out instead of being tagged as if it happened.
  * Uses MITRE's own data (ATT&CK v20.1 and ATLAS 2026.11) and tells you about IDs
    that are not in that release, because IDs are renumbered between versions.
  * Standard library only, no network calls.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import unicodedata
from functools import lru_cache
from pathlib import Path

from hints import ATLAS_HINTS, ATTACK_HINTS

__version__ = "0.1.0"

DATA_DIR = Path(__file__).resolve().parent / "data"
MAX_INPUT_CHARS = 2_000_000
MAX_EVIDENCE = 5

FRAMEWORKS = {"attack": "ATT&CK", "atlas": "ATLAS"}
CONFIDENCE_ORDER = {"explicit": 3, "strong": 2, "possible": 1}
CONFIDENCE_HELP = {
    "explicit": "The text names this technique ID.",
    "strong": "A phrase in the text is a known sign of this behaviour.",
    "possible": "Only the technique's name appears in the text. Check the context.",
}

# Technique names that are ordinary English phrases. They are never matched by name alone.
_NAME_STOPLIST = frozenset(n.lower() for n in (
    "Web Service", "System Services", "Data Manipulation", "Account Manipulation", "Remote Services",
    "Social Engineering", "Hardware Additions", "Proxy", "Phishing for Information", "Trusted Relationship",
    "Valid Accounts", "Impersonation", "Data Staged", "Service Stop", "Native API", "Software Discovery",
    "Query Registry", "Modify Registry", "Screen Capture", "Archive Collected Data", "Data Destruction",
    "Direct", "Indirect", "Triggered", "AI Agent",
))
# ATLAS reuses plain ATT&CK names ("Phishing", "Malicious Link"). Only match an ATLAS technique by
# name when the name itself is clearly about AI; the hand-written hints cover the rest.
_ATLAS_NAME_WORDS = frozenset({"llm", "rag", "prompt", "jailbreak", "poisoning", "poisoned", "deepfakes",
                               "agentic", "mcp"})
# Short coaching notes for suggestions that need a human decision.
_NOTES = {
    "T1698": "Indirect means the instruction came from content the AI read (a web page, email or file).",
    "T1699": "Direct means the person using the AI typed it. If it came from content the AI read, use Indirect.",
    "AML.T0051": "Pick Direct or Indirect below depending on where the instruction came from.",
    "T1041": "Pick the one that matches how the data left: the attacker's control channel (T1041) or a web service (T1567).",
    "T1567": "Pick the one that matches how the data left: the attacker's control channel (T1041) or a web service (T1567).",
    "T1078": "A person logged in with real credentials. Ask how they got them: phishing, a leak, or guessing.",
    "T1685": "Say which tool was switched off, so the right detection can be written.",
}
# Single words that are safe to match as a technique name.
_NAME_SINGLE_OK = frozenset({"phishing", "masquerading", "defacement", "kerberoasting", "keylogging",
                             "powershell", "rundll32", "regsvr32", "mshta", "msbuild", "dcsync"})

_NEGATORS = re.compile(
    r"\b(?:no|not|never|none|without|unable to|failed to|cannot|can'?t|didn'?t|wasn'?t|weren'?t|isn'?t|aren'?t|"
    r"hasn'?t|haven'?t|couldn'?t|wouldn'?t|no evidence of|ruled out|false positive)\b")
_ID_RE = re.compile(r"(?<![A-Za-z0-9.])(?:AML\.)?T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])")
_PUNCT_TO_SPACE = str.maketrans({c: " " for c in "-_/\\+"})
_UNSAFE_CATEGORIES = {"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"}


# --------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------

@lru_cache(maxsize=1)
def load_data() -> dict:
    out = {}
    for key in FRAMEWORKS:
        path = DATA_DIR / f"{key}.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["tactic_index"] = {t["shortname"]: t for t in data["tactics"]}
        data["tactic_order"] = {t["shortname"]: i for i, t in enumerate(data["tactics"])}
        out[key] = data
    return out


def full_name(framework: str, tid: str) -> str:
    techniques = load_data()[framework]["techniques"]
    t = techniques[tid]
    return f"{techniques[t['parent']]['name']}: {t['name']}" if t["parent"] else t["name"]


def lookup(tid: str) -> dict | None:
    """Return what MITRE says about one technique ID, or None if it is not in this release."""
    framework = "atlas" if tid.upper().startswith("AML.") else "attack"
    tid = tid.upper()
    t = load_data()[framework]["techniques"].get(tid)
    if t is None:
        return None
    data = load_data()[framework]
    return {
        "id": tid, "framework": framework, "name": full_name(framework, tid), "summary": t["summary"],
        "url": t["url"], "tactics": [data["tactic_index"][x]["name"] for x in t["tactics"] if x in data["tactic_index"]],
    }


# --------------------------------------------------------------------------
# Text handling
# --------------------------------------------------------------------------

def safe_text(value: str, limit: int | None = None) -> str:
    """Make control and invisible characters visible, so hostile text can't act on a terminal."""
    out = []
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_CATEGORIES:
            cp = ord(ch)
            out.append("\\u%04x" % cp if cp < 0x10000 else "\\U%08x" % cp)
        else:
            out.append(ch)
    text = "".join(out)
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _csv_safe(cell: str) -> str:
    return "'" + cell if cell and cell[0] in "=+-@\t\r" else cell


def normalise(text: str) -> tuple[str, list[int]]:
    """Lowercase, turn - _ / \\ + into spaces and squash whitespace.

    Returns the cleaned text and, for each cleaned character, its index in the original.
    """
    out: list[str] = []
    imap: list[int] = []
    prev_space = True
    for i, ch in enumerate(text):
        for lc in ch.lower():
            if lc == "’":
                lc = "'"
            lc = lc.translate(_PUNCT_TO_SPACE)
            if lc.isspace():
                if prev_space:
                    continue
                lc = " "
                prev_space = True
            else:
                prev_space = False
            out.append(lc)
            imap.append(i)
    imap.append(len(text))
    return "".join(out), imap


def _norm_phrase(phrase: str) -> str:
    return " ".join(phrase.lower().translate(_PUNCT_TO_SPACE).split())


def _utf16_index(text: str) -> list[int] | None:
    """Code point index -> UTF-16 index (what a browser uses). None if they are identical."""
    if not text or max(text) < "\U00010000":
        return None
    idx = [0] * (len(text) + 1)
    n = 0
    for i, ch in enumerate(text):
        idx[i] = n
        n += 2 if ord(ch) >= 0x10000 else 1
    idx[len(text)] = n
    return idx


# --------------------------------------------------------------------------
# Matchers (built once)
# --------------------------------------------------------------------------

def _phrase_regex(phrases) -> re.Pattern:
    parts = sorted({_norm_phrase(p) for p in phrases}, key=len, reverse=True)
    body = "|".join(re.escape(p) for p in parts)
    return re.compile(rf"(?<![a-z0-9])(?:{body})(?![a-z0-9])")


@lru_cache(maxsize=1)
def _matchers() -> list[tuple[str, str, str, re.Pattern]]:
    """(framework, technique ID, how it matches, compiled regex) for hint phrases and names."""
    data = load_data()
    result = []
    for framework, hints in (("attack", ATTACK_HINTS), ("atlas", ATLAS_HINTS)):
        merged: dict[str, list[str]] = {}
        for tid, phrases in hints:
            merged.setdefault(tid, []).extend(phrases)
        for tid, phrases in merged.items():
            result.append((framework, tid, "hint", _phrase_regex(phrases)))
        for tid, t in data[framework]["techniques"].items():
            name = _norm_phrase(t["name"])
            words = name.split()
            if name in _NAME_STOPLIST or len(name) < 8:
                continue
            if len(words) < 2 and name not in _NAME_SINGLE_OK:
                continue
            if framework == "atlas" and not (set(words) & _ATLAS_NAME_WORDS):
                continue
            result.append((framework, tid, "name", _phrase_regex([name])))
    return result


# --------------------------------------------------------------------------
# Tagging
# --------------------------------------------------------------------------

def _is_negated(norm: str, start: int) -> bool:
    """True if a negating word sits just before the match, in the same sentence."""
    window = norm[max(0, start - 40):start]
    cut = max(window.rfind("."), window.rfind("\n"), window.rfind(";"))
    window = window[cut + 1:]
    return bool(_NEGATORS.search(window))


def tag(text: str, *, include_possible: bool = True) -> dict:
    """Suggest ATT&CK and ATLAS techniques for `text`. Returns a plain dict."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if len(text) > MAX_INPUT_CHARS:
        raise ValueError(f"Input is too large (limit {MAX_INPUT_CHARS:,} characters).")

    data = load_data()
    norm, imap = normalise(text)
    u16 = _utf16_index(text)

    def span_of(s: int, e: int) -> list[int]:
        a, b = imap[s], imap[e] if e < len(imap) else len(text)
        b = max(b, a + 1)
        return [u16[a] if u16 else a, u16[b] if u16 else b]

    def snippet(s: int, e: int) -> str:
        a, b = imap[s], imap[e - 1] + 1
        return safe_text(" ".join(text[a:b].split()), 80)

    found: dict[tuple[str, str], dict] = {}

    def add(framework, tid, via, s, e, negated):
        key = (framework, tid)
        item = found.get(key)
        if item is None:
            item = found[key] = {"framework": framework, "id": tid, "evidence": []}
        if len(item["evidence"]) < MAX_EVIDENCE and not any(ev["span"] == span_of(s, e) for ev in item["evidence"]):
            item["evidence"].append({"text": snippet(s, e), "span": span_of(s, e), "via": via, "negated": negated,
                                     "_raw": (s, e)})

    # 1. IDs written in the text.
    unknown: dict[str, list] = {}
    for m in _ID_RE.finditer(text):
        raw = m.group(0).upper()
        framework = "atlas" if raw.startswith("AML.") else "attack"
        if raw in data[framework]["techniques"]:
            key = (framework, raw)
            item = found.setdefault(key, {"framework": framework, "id": raw, "evidence": []})
            if len(item["evidence"]) < MAX_EVIDENCE:
                a, b = m.span()
                item["evidence"].append({"text": raw, "span": [u16[a] if u16 else a, u16[b] if u16 else b],
                                         "via": "id", "negated": False, "_raw": None})
        else:
            a, b = m.span()
            unknown.setdefault(raw, []).append([u16[a] if u16 else a, u16[b] if u16 else b])

    # 2. Phrases and names.
    for framework, tid, via, rx in _matchers():
        for m in rx.finditer(norm):
            add(framework, tid, via, m.start(), m.end(), _is_negated(norm, m.start()))

    # 3. Drop a parent technique when every piece of its evidence is also evidence of a child.
    for (framework, tid), item in list(found.items()):
        children = [found[(framework, c)] for (f, c) in found
                    if f == framework and data[framework]["techniques"][c]["parent"] == tid]
        if not children:
            continue
        child_spans = [ev["_raw"] for ch in children for ev in ch["evidence"] if ev["_raw"]]
        item["evidence"] = [ev for ev in item["evidence"]
                            if ev["_raw"] is None or not any(ev["_raw"][0] < ce and cs < ev["_raw"][1]
                                                             for cs, ce in child_spans)]
        if not item["evidence"]:
            del found[(framework, tid)]

    # 4. Build the suggestions.
    suggestions = []
    for (framework, tid), item in found.items():
        evidence = item["evidence"]
        if not evidence:
            continue
        vias = {ev["via"] for ev in evidence if not ev["negated"]} or {ev["via"] for ev in evidence}
        confidence = "explicit" if "id" in vias else "strong" if "hint" in vias else "possible"
        if confidence == "possible" and not include_possible:
            continue
        ruled_out = all(ev["negated"] for ev in evidence)
        t = data[framework]["techniques"][tid]
        tactic_index = data[framework]["tactic_index"]
        suggestions.append({
            "id": tid, "framework": framework, "name": full_name(framework, tid),
            "tactics": [{"id": tactic_index[x]["id"], "name": tactic_index[x]["name"]} for x in t["tactics"] if x in tactic_index],
            "summary": t["summary"], "url": t["url"],
            "confidence": confidence, "status": "possibly-ruled-out" if ruled_out else "suggested",
            "note": _NOTES.get(tid),
            "evidence": [{k: v for k, v in ev.items() if k != "_raw"} for ev in evidence],
            "_first_tactic": min((data[framework]["tactic_order"].get(x, 99) for x in t["tactics"]), default=99),
        })

    suggestions.sort(key=lambda s: (s["status"] != "suggested", s["framework"] != "attack", s["_first_tactic"],
                                    -CONFIDENCE_ORDER[s["confidence"]], s["id"]))
    for s in suggestions:
        del s["_first_tactic"]

    active = [s for s in suggestions if s["status"] == "suggested"]
    tactics_hit = []
    for s in active:
        for t in s["tactics"]:
            label = t["name"] if s["framework"] == "attack" else f"{t['name']} (AI)"
            if label not in tactics_hit:
                tactics_hit.append(label)

    return {
        "tool": "attack-tagger",
        "version": __version__,
        "input_chars": len(text),
        "data": {fw: {"name": data[fw]["meta"]["name"], "version": data[fw]["meta"]["version"]} for fw in FRAMEWORKS},
        "summary": {
            "suggestions": len(active),
            "possibly_ruled_out": len(suggestions) - len(active),
            "by_confidence": {c: sum(1 for s in active if s["confidence"] == c) for c in CONFIDENCE_ORDER},
            "ai_related": sum(1 for s in active if s["framework"] == "atlas" or s["id"] in _ATTACK_AI_IDS),
            "tactics": tactics_hit,
            "unknown_ids": sorted(unknown),
        },
        "suggestions": suggestions,
        "unknown_ids": [_describe_unknown(k, v[:MAX_EVIDENCE]) for k, v in sorted(unknown.items())],
    }


def _describe_unknown(tid: str, spans: list) -> dict:
    """An ID that is not in this release. MITRE's own data says what replaced it, when it was retired."""
    new_id = load_data()["attack"].get("renumbered", {}).get(tid)
    replaced_by = {"id": new_id, "name": full_name("attack", new_id)} if new_id else None
    return {"id": tid, "spans": spans, "replaced_by": replaced_by}


# ATT&CK techniques that are about AI itself (new in v20). Checked by a test against the data.
_ATTACK_AI_IDS = frozenset({"T1698", "T1699", "T1700", "T1588.007", "T1682", "T1608.007", "T1685.007"})


# --------------------------------------------------------------------------
# Exports
# --------------------------------------------------------------------------

def _chosen(result, keep):
    rows = [s for s in result["suggestions"] if s["status"] == "suggested"]
    return [s for s in rows if keep is None or s["id"] in keep]


def to_text(result, keep=None) -> str:
    rows = _chosen(result, keep)
    d = result["data"]
    lines = [f"ATT&CK Tagger {result['version']} ({d['attack']['name']} v{d['attack']['version']}, "
             f"{d['atlas']['name']} {d['atlas']['version']}): {len(rows)} suggested technique(s)", ""]
    for framework in FRAMEWORKS:
        group = [s for s in rows if s["framework"] == framework]
        if not group:
            continue
        lines.append("Attacks on AI systems (ATLAS)" if framework == "atlas" else "Enterprise ATT&CK")
        for s in group:
            tactics = ", ".join(t["name"] for t in s["tactics"])
            lines.append(f"  {s['id']:<14} {s['name']}  [{tactics}]  ({s['confidence']})")
            for ev in s["evidence"][:2]:
                lines.append(f"      because: \"{ev['text']}\"")
            if s["note"]:
                lines.append(f"      note: {s['note']}")
        lines.append("")
    ruled_out = [s for s in result["suggestions"] if s["status"] != "suggested"]
    if ruled_out:
        lines.append("Mentioned, but the text may say it did NOT happen:")
        lines.extend(f"  {s['id']:<14} {s['name']}" for s in ruled_out)
        lines.append("")
    if result["unknown_ids"]:
        lines.append("IDs in the text that are not in this MITRE release:")
        for u in result["unknown_ids"]:
            rep = u["replaced_by"]
            lines.append(f"  {u['id']}  " + (f"retired. MITRE now uses {rep['id']} {rep['name']}" if rep
                                             else "unknown. Mistyped, or from another release."))
        lines.append("")
    lines.append("These are suggestions. Check each one against the incident before you rely on it.")
    return "\n".join(lines) + "\n"


def to_csv(result, keep=None) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["framework", "id", "name", "tactics", "confidence", "evidence", "url"])
    for s in _chosen(result, keep):
        w.writerow([FRAMEWORKS[s["framework"]], s["id"], _csv_safe(s["name"]),
                    _csv_safe("; ".join(t["name"] for t in s["tactics"])), s["confidence"],
                    _csv_safe(" | ".join(ev["text"] for ev in s["evidence"])), s["url"]])
    return buf.getvalue()


def to_navigator(result, keep=None) -> dict:
    """A layer file for MITRE's ATT&CK Navigator (layer format 4.5). ATT&CK techniques only."""
    rows = [s for s in _chosen(result, keep) if s["framework"] == "attack"]
    major = str(result["data"]["attack"]["version"]).split(".")[0]
    scores = {"explicit": 100, "strong": 100, "possible": 40}
    return {
        "name": "ATT&CK Tagger export",
        "versions": {"attack": major, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques suggested by ATT&CK Tagger. Suggestions only: confirm each against the incident.",
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False},
        "hideDisabled": False,
        "techniques": [{
            "techniqueID": s["id"], "score": scores[s["confidence"]], "enabled": True, "showSubtechniques": True,
            "comment": "; ".join(f'"{ev["text"]}"' for ev in s["evidence"][:3]),
        } for s in rows],
        "gradient": {"colors": ["#ffffff", "#2f8f83"], "minValue": 0, "maxValue": 100},
        "legendItems": [], "metadata": [], "links": [],
        "showTacticRowBackground": False, "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True, "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def _read_input(path: str | None) -> str:
    if path in (None, "-"):
        return sys.stdin.read(MAX_INPUT_CHARS + 1)
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read(MAX_INPUT_CHARS + 1)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="attack_tagger",
                                description="Suggest MITRE ATT&CK and ATLAS technique labels for plain-English text.")
    p.add_argument("file", nargs="?", help="File to read. Omit or use - to read from stdin.")
    p.add_argument("--format", choices=["text", "json", "csv", "navigator"], default="text")
    p.add_argument("--strong-only", action="store_true", help="Hide suggestions that only match a technique's name.")
    p.add_argument("--lookup", metavar="ID", help="Show what MITRE says about one technique, e.g. T1059.001.")
    p.add_argument("--demo", action="store_true", help="Tag the built-in synthetic incident write-up.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    if args.lookup:
        info = lookup(args.lookup.strip())
        if info is None:
            print(f"error: {args.lookup} is not in this MITRE release "
                  f"(ATT&CK v{load_data()['attack']['meta']['version']}, ATLAS {load_data()['atlas']['meta']['version']}). "
                  "Technique IDs are renumbered between releases.", file=sys.stderr)
            return 1
        print(f"{info['id']}  {info['name']}\nTactic: {', '.join(info['tactics'])}\n\n{info['summary']}\n\n{info['url']}")
        return 0

    try:
        if args.demo:
            from samples import demo_text
            text = demo_text()
        else:
            text = _read_input(args.file)
        result = tag(text, include_possible=not args.strong_only)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=True))
    elif args.format == "csv":
        sys.stdout.write(to_csv(result))
    elif args.format == "navigator":
        print(json.dumps(to_navigator(result), indent=2, ensure_ascii=True))
    else:
        sys.stdout.write(to_text(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
