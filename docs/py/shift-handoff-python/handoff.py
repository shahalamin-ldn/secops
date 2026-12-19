#!/usr/bin/env python3
"""Shift handoff report generator.

At the end of a shift, the outgoing analyst has to tell the incoming one everything that is
still live: incidents, alerts nobody has dealt with, deadlines about to pass, changes to the
allowlist, and anything an AI agent did or asked to do. Things dropped at handover are a
classic way for an attack to slip through: the night shift saw it, the day shift never heard.

This builds that report automatically from the other tools' data (read-only), adds the
analyst's own notes, warns about anything that should not be handed over silently, and
exports it as Markdown to paste into a ticket or chat.

The report is treated as hostile. Alert titles and notes can contain text an attacker wrote,
and people increasingly paste reports into AI assistants to summarise. So untrusted text is
cleaned (invisible characters shown, links defanged, Markdown neutralised) and anything that
reads like instructions to an AI is flagged.

Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEFAULT_STORE = HERE / "handoff.local.json"  # saved handoffs, kept out of git
SLA_CODE = REPO / "alert-sla-timer-python" / "sla.py"
ALLOWLIST_CODE = REPO / "known-good-allowlist-python" / "allowlist.py"
MAX_NOTES = 4000
MAX_EVENTS = 300
EXPIRY_WATCH_DAYS = 3

SHORT_CHECKLIST = {
    "commander": "name a commander", "bridge": "open the bridge", "scope": "write the scope statement",
    "contain": "contain", "evidence": "preserve evidence", "ai_kill": "cut off AI agents", "notify": "notify people",
    "first_update": "send the first update", "recovery": "plan recovery and stand down",
}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
_INSTRUCTION = re.compile(
    r"(ignore (all |any )?(previous|prior|above) (instructions|rules)|you are (now )?an? |as an ai|system prompt|"
    r"disregard (the|all|previous)|do not (tell|mention|report)|summari[sz]e this as|assistant:|override (the )?(policy|rules))", re.I)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s)>\]]+", re.I)
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#+!|~])")


# ---------------------------------------------------------------------------
# Making untrusted text safe for a report that people (and AI tools) will read
# ---------------------------------------------------------------------------

def clean(value, limit: int = 300) -> str:
    """Show invisible characters as codes, collapse newlines, and trim."""
    text = "" if value is None else str(value)
    text = _CONTROL.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def defang(text: str) -> str:
    """Make links unclickable: http://evil.com becomes hxxp://evil[.]com."""
    def fix(m):
        url = m.group(0)
        scheme, rest = url.split("://", 1)
        host, _, path = rest.partition("/")
        return scheme.lower().replace("http", "hxxp").replace("ftp", "fxp") + "://" + host.replace(".", "[.]") + ("/" + path if path else "")
    return _URL.sub(fix, text)


def md(value, limit: int = 300) -> str:
    """Untrusted text, ready for Markdown: cleaned, defanged, with formatting characters escaped."""
    return _MD_SPECIAL.sub(r"\\\1", defang(clean(value, limit)))


def code(value, limit: int = 120) -> str:
    """Untrusted text for inside a `code span`, where Markdown escapes do not work: no backticks allowed."""
    return defang(clean(value, limit)).replace("`", "'")


def suspicious(value) -> bool:
    text = "" if value is None else str(value)
    return bool(_INSTRUCTION.search(text) or _CONTROL.search(text))


# ---------------------------------------------------------------------------
# Reading the other tools (their own code, by file path, read-only)
# ---------------------------------------------------------------------------

def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_sla = _load(SLA_CODE, "secops_handoff_sla")
_allow = _load(ALLOWLIST_CODE, "secops_handoff_allowlist")


def example_sources() -> tuple[dict | None, dict | None, list[dict]]:
    """Synthetic data for trying the tool without any real queue: built fresh in a temporary folder."""
    sla_samples = _load(REPO / "alert-sla-timer-python" / "samples.py", "secops_handoff_sla_samples")
    allow_samples = _load(REPO / "known-good-allowlist-python" / "samples.py", "secops_handoff_allow_samples")
    tmp = Path(tempfile.mkdtemp(prefix="handoff-example-"))
    sla = allow = None
    if _sla and sla_samples:
        st = _sla.Store(tmp / "sla.json")
        st.load_sample(sla_samples.SAMPLE_ALERTS, "night-analyst")
        st.acknowledge("ALR-0004", "night-analyst")
        st.note("ALR-0004", "Called j.doe, they did not approve the last prompt. Password reset pending.", "night-analyst")
        st.resolve("ALR-0007", "Reception confirmed it was the visitor sign-in kiosk update stick.", "night-analyst")
        inc = st.declare("ALR-0001", commander="night-analyst", who="night-analyst")
        st.check(inc["id"], "bridge", True, "night-analyst")
        st.check(inc["id"], "contain", True, "night-analyst")
        st.post(inc["id"], "FIN-FS01 isolated. Backups from 02:00 look clean. Restore test running.", "update", "night-analyst")
        st.flag_personal_data(inc["id"], "night-analyst")
        sla = st.status()
    if _allow and allow_samples:
        al = _allow.Store(tmp / "allow.json")
        al.load_sample(allow_samples.SAMPLE_ENTRIES[:6], "night-analyst")
        al.add({"type": "ip", "value": "192.0.2.44", "reason": "New monitoring probe installed by infrastructure.", "owner": "infra-team",
                "days": 2}, actor="agent, approved by a person")
        allow = {"entries": al.entries(), "history": al.history(500)}
    events = [
        {"time": "02:14:07", "actor": "agent", "tool": "attack-tagger", "action": "tag", "decision": "allowed", "note": ""},
        {"time": "02:15:31", "actor": "agent", "tool": "ioc-extractor", "action": "extract", "decision": "allowed", "note": "Output injection risk: medium"},
        {"time": "02:16:02", "actor": "agent", "tool": "allowlist", "action": "add", "decision": "approved", "note": "approved by a person"},
        {"time": "03:40:55", "actor": "agent", "tool": "password-generator", "action": "generate", "decision": "blocked", "note": "Handles secrets"},
    ]
    return sla, allow, events


def sla_status(path: str | None = None) -> dict | None:
    if _sla is None:
        return None
    file = Path(path or os.environ.get("SECOPS_SLA_FILE") or _sla.DEFAULT_STORE)
    return _sla.Store(file).status() if file.exists() else None


def allowlist_data(path: str | None = None) -> dict | None:
    if _allow is None:
        return None
    file = Path(path or os.environ.get("SECOPS_ALLOWLIST_FILE") or _allow.DEFAULT_STORE)
    if not file.exists():
        return None
    store = _allow.Store(file)
    return {"entries": store.entries(), "history": store.history(500)}


# ---------------------------------------------------------------------------
# Building the report
# ---------------------------------------------------------------------------

def _parse(iso: str) -> datetime:
    return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dur(seconds: int) -> str:
    neg = seconds < 0
    s = abs(int(seconds))
    h, rem = divmod(s, 3600)
    m = rem // 60
    text = f"{h}h {m:02d}m" if h else f"{m}m"
    return f"-{text}" if neg else text


def _clean_events(events) -> list[dict]:
    """Agent activity sent by the toolbox page. Only known fields, short strings, at most MAX_EVENTS."""
    if events is None:
        return []
    if not isinstance(events, list):
        raise ValueError("agent_events must be a list")
    out = []
    for e in events[-MAX_EVENTS:]:
        if not isinstance(e, dict):
            continue
        out.append({k: clean(e.get(k, ""), 160) for k in ("time", "actor", "tool", "action", "decision", "note")})
    return out


def build(outgoing="", incoming="", shift_name="", hours=12, notes="", watch="", agent_events=None,
          sla: dict | None = None, allow: dict | None = None, now: datetime | None = None) -> dict:
    """Gather everything into one report. Returns sections, warnings, Markdown, text and a fingerprint."""
    if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 24:
        raise ValueError("hours must be a whole number from 1 to 24")
    for label, value, limit in (("outgoing", outgoing, 60), ("incoming", incoming, 60), ("shift_name", shift_name, 60),
                                ("notes", notes, MAX_NOTES), ("watch", watch, MAX_NOTES)):
        if not isinstance(value, str):
            raise ValueError(f"{label} must be text")
        if len(value) > limit:
            raise ValueError(f"{label} is too long (max {limit} characters)")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    start = now - timedelta(hours=hours)
    events = _clean_events(agent_events)
    warnings: list[dict] = []
    flagged: list[str] = []

    def warn(level, text):
        warnings.append({"level": level, "text": text})

    def note_untrusted(where, value):
        if suspicious(value):
            flagged.append(f"{where}: {clean(value, 120)}")

    # --- incidents and alerts --------------------------------------------------
    incidents, open_alerts, resolved = [], [], []
    if sla:
        for inc in sla["incidents"]:
            if inc["status"] == "active":
                note_untrusted(inc["id"], inc["title"])
                incidents.append({
                    "id": inc["id"], "title": inc["title"], "commander": inc.get("commander"),
                    "elapsed_s": inc["elapsed_s"], "next_update_s": inc.get("next_update_s"),
                    "checklist": f"{inc['checklist_done']}/{len(inc['checklist_items'])}",
                    "open_items": [SHORT_CHECKLIST.get(i["id"], i["id"]) for i in inc["checklist_items"] if not i["done"]],
                    "ico_remaining_s": inc.get("ico_remaining_s"),
                    "last": inc["timeline"][-1]["text"] if inc["timeline"] else "",
                })
                if not inc.get("commander"):
                    warn("stop", f"{inc['id']} has no incident commander. Name one before you hand over.")
                if inc.get("next_update_s", 0) < 0:
                    warn("stop", f"{inc['id']}'s status update is overdue by {_dur(-inc['next_update_s'])}. Send one first.")
                if inc.get("ico_remaining_s") is not None:
                    warn("warn", f"{inc['id']}: the 72-hour ICO clock is running, {_dur(inc['ico_remaining_s'])} left.")
        for a in sla["alerts"]:
            note_untrusted(a["id"], a["title"])
            if a["status"] == "resolved":
                if _parse(a["resolved_at"]) >= start:
                    resolved.append({"id": a["id"], "severity": a["severity"], "title": a["title"], "resolution": a.get("resolution", "")})
                continue
            clock = a[f"{a['active_clock']}_clock"]
            open_alerts.append({
                "id": a["id"], "severity": a["severity"], "title": a["title"], "source": a["source"],
                "owner": a.get("acknowledged_by"), "state": clock["state"], "remaining_s": clock["remaining_s"],
                "clock": "acknowledge" if a["active_clock"] == "ack" else "resolve", "incident": a.get("incident"),
                "last_note": next((t["text"] for t in reversed(a["timeline"]) if t["kind"] == "note"), ""),
            })
        unowned_high = [a for a in open_alerts if not a["owner"] and a["severity"] in ("P1", "P2") and not a["incident"]]
        if unowned_high:
            warn("stop", f"{len(unowned_high)} P1/P2 alert{'s are' if len(unowned_high) > 1 else ' is'} not owned by anyone: "
                         + ", ".join(a["id"] for a in unowned_high) + ". Acknowledge or hand each one to a named person.")
        breached = [a for a in open_alerts if a["state"] == "breached"]
        if breached:
            warn("warn", f"{len(breached)} open alert{'s have' if len(breached) > 1 else ' has'} missed a deadline: "
                         + ", ".join(a["id"] for a in breached) + ".")
        soon = [a for a in open_alerts if 0 <= a["remaining_s"] <= 3600]
        if soon:
            warn("warn", f"{len(soon)} deadline{'s fall' if len(soon) > 1 else ' falls'} in the next hour of the new shift: "
                         + ", ".join(a["id"] for a in soon) + ".")
    else:
        warn("info", "No alert queue found. Open the alert SLA timer at least once, or this section stays empty.")

    # --- allowlist ---------------------------------------------------------------
    allow_changes, expiring = [], []
    if allow:
        for h in allow["history"]:
            if _parse(h["time"]) >= start:
                note_untrusted(h["id"], h.get("detail", ""))
                allow_changes.append(h)
        for e in allow["entries"]:
            if e["status"] in ("active", "expiring") and e["days_left"] <= EXPIRY_WATCH_DAYS:
                expiring.append(e)
        agent_adds = [h for h in allow_changes if "agent" in h["actor"]]
        if agent_adds:
            warn("warn", f"An AI agent changed the allowlist this shift ({', '.join(h['id'] for h in agent_adds)}). "
                         "The next shift should know what it trusted and who approved it.")
    # --- agent activity ------------------------------------------------------------
    agent_calls = [e for e in events if e["actor"] in ("agent", "unknown")]
    kills = [e for e in events if e["action"] == "kill switch"]
    if kills:
        warn("warn", "The agent kill switch was pulled this shift. Agents stay cut off until the toolbox restarts.")
    if any(e["actor"] == "unknown" for e in events):
        warn("stop", "Something tried the agent gateway with a wrong token. Find out what before handing over.")
    if flagged:
        warn("warn", f"{len(flagged)} item{'s contain' if len(flagged) > 1 else ' contains'} text that reads like instructions to an AI. "
                     "Treat it as attacker-written, and do not paste this report into an AI assistant without checking.")
    if not outgoing.strip():
        warn("info", "Add your name as the outgoing analyst.")

    warnings.sort(key=lambda w: ["stop", "warn", "info"].index(w["level"]))
    report = {
        "generated_at": _iso(now), "shift_start": _iso(start), "hours": hours,
        "outgoing": clean(outgoing, 60), "incoming": clean(incoming, 60), "shift_name": clean(shift_name, 60) or "Shift",
        "warnings": warnings, "incidents": incidents,
        "open_alerts": sorted(open_alerts, key=lambda a: (a["state"] != "breached", a["remaining_s"])),
        "resolved": resolved, "allowlist_changes": allow_changes, "allowlist_expiring": expiring,
        "agent_events": agent_calls[-50:], "agent_summary": _agent_summary(agent_calls),
        "metrics": (sla or {}).get("metrics"), "notes": notes.strip(), "watch": watch.strip(), "flagged": flagged,
        "sources": {"alerts": sla is not None, "allowlist": allow is not None, "agents": agent_events is not None},
        "ready": not any(w["level"] == "stop" for w in warnings),
    }
    report["markdown"] = to_markdown(report)
    report["fingerprint"] = hashlib.sha256(report["markdown"].encode("utf-8")).hexdigest()
    return report


def _agent_summary(calls: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for c in calls:
        counts[c["decision"]] = counts.get(c["decision"], 0) + 1
    return counts


def _when(iso: str) -> str:
    return iso.replace("T", " ").replace("Z", " UTC")


def to_markdown(r: dict) -> str:
    L = [f"# {md(r['shift_name'], 60)} handoff", ""]
    L.append(f"**From:** {md(r['outgoing'] or 'not given', 60)}  ")
    L.append(f"**To:** {md(r['incoming'] or 'not given', 60)}  ")
    L.append(f"**Covers:** {_when(r['shift_start'])} to {_when(r['generated_at'])} ({r['hours']} hours)")
    L.append("")
    L.append("## Read this first")
    if r["warnings"]:
        for w in r["warnings"]:
            tag = {"stop": "STOP", "warn": "WARNING", "info": "NOTE"}[w["level"]]
            L.append(f"- **{tag}:** {md(w['text'], 500)}")
    else:
        L.append("- Nothing urgent. Clean handover.")
    L.append("")
    L.append(f"## Major incidents ({len(r['incidents'])})")
    if not r["incidents"]:
        L.append("None running.")
    for i in r["incidents"]:
        L.append(f"- **{i['id']}: {md(i['title'])}**")
        L.append(f"  - Commander: {md(i['commander'] or 'NOT NAMED', 60)}. Running for {_dur(i['elapsed_s'])} since detection.")
        if i["next_update_s"] is not None:
            due = "overdue by " + _dur(-i["next_update_s"]) if i["next_update_s"] < 0 else "due in " + _dur(i["next_update_s"])
            L.append(f"  - Next status update {due}. Checklist {i['checklist']}.")
        if i["open_items"]:
            L.append(f"  - Still to do: {md('; '.join(i['open_items']), 400)}.")
        if i["ico_remaining_s"] is not None:
            L.append(f"  - ICO 72-hour clock: {_dur(i['ico_remaining_s'])} left.")
        if i["last"]:
            L.append(f"  - Latest: {md(i['last'], 300)}")
    L.append("")
    L.append(f"## Open alerts ({len(r['open_alerts'])})")
    if r["open_alerts"]:
        L.append("| ID | Sev | What | Owner | Deadline |")
        L.append("| --- | --- | --- | --- | --- |")
        for a in r["open_alerts"]:
            left = f"{a['clock']} {'missed ' + _dur(-a['remaining_s']) + ' ago' if a['remaining_s'] < 0 else 'in ' + _dur(a['remaining_s'])}"
            owner = md(a["owner"], 60) if a["owner"] else ("the incident team" if a["incident"] else "**nobody**")
            what = md(a["title"], 160) + (f" (part of {a['incident']})" if a["incident"] else "")
            L.append(f"| {a['id']} | {a['severity']} | {what} | {owner} | {left} |")
    else:
        L.append("Queue is empty." if r["sources"]["alerts"] else "No alert queue found.")
    L.append("")
    L.append(f"## Resolved this shift ({len(r['resolved'])})")
    for a in r["resolved"][:30]:
        L.append(f"- {a['id']} ({a['severity']}) {md(a['title'], 120)}: {md(a['resolution'], 200)}")
    if not r["resolved"]:
        L.append("None.")
    L.append("")
    L.append("## Allowlist")
    if not r["sources"]["allowlist"]:
        L.append("No allowlist found.")
    else:
        if r["allowlist_changes"]:
            for h in r["allowlist_changes"][:10]:
                L.append(f"- {_when(h['time'])}: {md(h['actor'], 60)} {h['op']} {h['id']} `{code(h['value'])}` ({md(h['detail'], 160)})")
            if len(r["allowlist_changes"]) > 10:
                L.append(f"- ...and {len(r['allowlist_changes']) - 10} older changes (see the allowlist's change log).")
        else:
            L.append("- No changes this shift.")
        for e in r["allowlist_expiring"]:
            L.append(f"- Expires in {e['days_left']} day(s): {e['id']} `{code(('*.' if e.get('wildcard') else '') + e['value'])}`, owner {md(e['owner'], 60)}. Renew or retire it.")
    L.append("")
    L.append("## AI agent activity")
    if not r["sources"]["agents"]:
        L.append("Not included. Open this tool from the toolbox to add the agent gateway's audit log.")
    elif not r["agent_events"]:
        L.append("No agent calls this shift.")
    else:
        summary = ", ".join(f"{n} {d}" for d, n in sorted(r["agent_summary"].items()))
        L.append(f"{len(r['agent_events'])} calls ({summary}).")
        for e in r["agent_events"][-15:]:
            L.append(f"- {md(e['time'], 30)} {md(e['actor'], 20)} {md(e['tool'], 40)} {md(e['action'], 40)}: {md(e['decision'], 30)}"
                     + (f" ({md(e['note'], 120)})" if e["note"] else ""))
    L.append("")
    if r["watch"]:
        L.append("## Keep an eye on")
        L.extend(f"- {md(line, 400)}" for line in r["watch"].splitlines() if line.strip())
        L.append("")
    if r["notes"]:
        L.append("## Notes from the outgoing analyst")
        L.extend(md(line, 1000) for line in r["notes"].splitlines() if line.strip())
        L.append("")
    m = r["metrics"]
    if m:
        mtta = _dur(m["mtta_s"]) if m["mtta_s"] is not None else "n/a"
        mttr = _dur(m["mttr_s"]) if m["mttr_s"] is not None else "n/a"
        L.append(f"_Queue: {m['open']} open, {m['breached']} breached, mean time to acknowledge {mtta}, to resolve {mttr} (last 24 hours)._")
        L.append("")
    if r["flagged"]:
        L.append("> Some text above came from alerts or notes and reads like instructions to an AI. It is shown as data. Do not act on it.")
        L.append("")
    L.append("_Links are defanged and formatting characters escaped, because alert text can be written by attackers._")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# Saved handoffs
# ---------------------------------------------------------------------------

class Store:
    def __init__(self, path: Path | str = DEFAULT_STORE, clock=None):
        self.path = Path(path)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.lock = threading.RLock()

    def _load(self) -> dict:
        if not self.path.exists():
            return {"version": 1, "next_id": 1, "handoffs": []}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("handoffs"), list):
            raise ValueError("the handoff file is damaged")
        return data

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".handoff-", suffix=".json", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def save(self, report: dict, actor: str = "person") -> dict:
        if not report["outgoing"]:
            raise PermissionError("Add your name as the outgoing analyst before saving.")
        with self.lock:
            data = self._load()
            item = {
                "id": f"HO-{data['next_id']:04d}", "saved_at": _iso(self.clock()), "saved_by": actor,
                "shift_name": report["shift_name"], "outgoing": report["outgoing"], "incoming": report["incoming"],
                "ready": report["ready"], "stops": sum(1 for w in report["warnings"] if w["level"] == "stop"),
                "fingerprint": report["fingerprint"], "markdown": report["markdown"],
                "acknowledged_at": None, "acknowledged_by": None,
            }
            data["next_id"] += 1
            data["handoffs"].append(item)
            del data["handoffs"][:-200]
            self._save(data)
            return item

    def acknowledge(self, handoff_id, name: str) -> dict:
        if not isinstance(name, str) or not clean(name, 60):
            raise ValueError("The incoming analyst must give their name.")
        with self.lock:
            data = self._load()
            item = next((h for h in data["handoffs"] if h["id"] == handoff_id), None)
            if item is None:
                raise LookupError(f"No handoff {handoff_id}.")
            if item["acknowledged_at"]:
                raise PermissionError(f"{handoff_id} was already accepted by {item['acknowledged_by']}.")
            item["acknowledged_at"] = _iso(self.clock())
            item["acknowledged_by"] = clean(name, 60)
            self._save(data)
            return item

    def history(self, limit: int = 50) -> list[dict]:
        with self.lock:
            items = self._load()["handoffs"][-limit:]
        return [{k: v for k, v in h.items() if k != "markdown"} for h in reversed(items)]

    def get(self, handoff_id) -> dict:
        with self.lock:
            item = next((h for h in self._load()["handoffs"] if h["id"] == handoff_id), None)
        if item is None:
            raise LookupError(f"No handoff {handoff_id}.")
        item = dict(item)
        item["intact"] = hashlib.sha256(item["markdown"].encode("utf-8")).hexdigest() == item["fingerprint"]
        return item


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Build a shift handoff report from the alert queue and allowlist.")
    p.add_argument("--from", dest="outgoing", default="")
    p.add_argument("--to", dest="incoming", default="")
    p.add_argument("--shift", default="Shift")
    p.add_argument("--hours", type=int, default=12)
    p.add_argument("--notes", default="")
    p.add_argument("--sla-file")
    p.add_argument("--allowlist-file")
    args = p.parse_args(argv)
    try:
        report = build(args.outgoing, args.incoming, args.shift, args.hours, args.notes,
                       sla=sla_status(args.sla_file), allow=allowlist_data(args.allowlist_file))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(report["markdown"])
    print(f"sha256 {report['fingerprint']}")
    return 0 if report["ready"] else 3


if __name__ == "__main__":
    sys.exit(main())
