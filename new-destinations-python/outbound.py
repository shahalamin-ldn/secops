#!/usr/bin/env python3
"""New outbound IP and domain tracker: where did our machines connect today that they've
never connected to before?

It learns every destination (domain, or IP when there's no name) seen in the history,
then lists today's first-seen ones and scores them: never seen anywhere, raw IP with no
name, odd port, large uploads, connections on a regular timer (beaconing), names that look
like a familiar destination, random-looking names, and AI services. A destination that
appears on many machines at once is more likely a planned rollout and is scored down.

Built on one assumption: attackers routinely use AI agents. Agents call AI model APIs to
decide their next step, and staff paste data into AI tools nobody approved. So a machine
talking to an AI service for the first time is called out, unless it's the approved one.
"""
from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import math
import random
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

COMMON_PORTS = {80, 443, 53, 123, 587, 993, 22}
BIG_UPLOAD = 5_000_000
AI_SERVICE = re.compile(r"(^|\.)(openai\.com|anthropic\.com|generativelanguage\.googleapis\.com|mistral\.ai|cohere\.(ai|com)|groq\.com|openrouter\.ai|together\.xyz|deepseek\.com|huggingface\.co|perplexity\.ai)$"
                        r"|(^|[.-])(llm|genai|gpt|ai-?api|inference)[.-]", re.I)


def _t(s):
    t = datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def parse(text: str) -> list[dict]:
    text = (text or "").lstrip("\ufeff")
    if not text.strip():
        raise ValueError("No connections given.")
    try:
        raw = json.loads(text) if text.lstrip().startswith("[") else list(csv.DictReader(io.StringIO(text)))
    except ValueError:
        raise ValueError("That looks like JSON but doesn't parse.")
    if not isinstance(raw, list) or len(raw) > 500_000:
        raise ValueError("Connections must be a list (up to 500,000).")
    out = []
    for n, r in enumerate(raw, 1):
        if not isinstance(r, dict):
            raise ValueError(f"Row {n} isn't an object.")
        low = {str(k).strip().lower(): ("" if v is None else str(v).strip()) for k, v in r.items()}
        try:
            t = _t(low.get("time") or low.get("timestamp", ""))
            port = int(low.get("dest_port") or low.get("port") or 443)
            sent = int(float(low.get("bytes_out") or low.get("bytes_sent") or 0))
        except ValueError:
            raise ValueError(f"Row {n}: time, port and bytes must be readable.")
        dom = (low.get("dest_domain") or low.get("domain") or low.get("query") or "").lower().rstrip(".")
        ip = low.get("dest_ip") or low.get("ip") or ""
        if not low.get("host") or not (dom or ip):
            raise ValueError(f"Row {n} needs a host and a destination (domain or IP).")
        out.append({"time": t, "host": low["host"], "domain": dom, "ip": ip, "port": port, "sent": sent, "process": low.get("process", "")})
    out.sort(key=lambda c: c["time"])
    return out


def _dest(c):
    return c["domain"] or c["ip"]


def _base(domain: str) -> str:
    parts = domain.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values()) if s else 0.0


def _skeleton(s: str) -> str:
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a", "$": "s", "-": ""})
    return s.translate(table).replace("rn", "m").replace("vv", "w")


def _beacon(times: list[datetime]) -> float | None:
    if len(times) < 6:
        return None
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    mean = statistics.mean(gaps)
    if mean <= 0:
        return None
    return mean if statistics.pstdev(gaps) / mean < 0.2 else None


def analyse(conns: list[dict], approved_ai: list[str] | None = None) -> dict:
    if not conns:
        raise ValueError("No connections given.")
    end = conns[-1]["time"]
    today = datetime(end.year, end.month, end.day, tzinfo=timezone.utc)
    hist = [c for c in conns if c["time"] < today]
    now = [c for c in conns if c["time"] >= today]
    if not hist:
        raise ValueError("Need history before today to know what's new.")
    known = {_dest(c) for c in hist}
    known_bases = {_base(c["domain"]) for c in hist if c["domain"]}
    host_known = defaultdict(set)
    for c in hist:
        host_known[c["host"]].add(_dest(c))
    approved = {a.lower() for a in (approved_ai or [])}
    groups = defaultdict(list)
    for c in now:
        if _dest(c) not in host_known[c["host"]]:
            groups[_dest(c)].append(c)
    findings = []
    for dest, cs in groups.items():
        hosts = sorted({c["host"] for c in cs})
        why, score = [], 0
        anywhere = dest not in known
        if anywhere:
            why.append("Never seen from any machine before today.")
            score += 35
        else:
            why.append(f"New for {', '.join(hosts[:3])}, but other machines already use it.")
            score += 5
        dom = cs[0]["domain"]
        if not dom:
            try:  # internal ranges only (documentation ranges count as "outside" so the sample behaves like the internet)
                a = ipaddress.ip_address(dest)
                private = any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128"))
            except ValueError:
                private = False
            if not private:
                why.append("A raw IP address with no name: normal software almost always uses names.")
                score += 15
        odd_ports = sorted({c["port"] for c in cs} - COMMON_PORTS)
        if odd_ports:
            why.append(f"Unusual port(s): {', '.join(map(str, odd_ports[:4]))}.")
            score += 10
        sent = sum(c["sent"] for c in cs)
        if sent >= BIG_UPLOAD:
            why.append(f"{sent / 1e6:.1f} MB sent out: more going out than a normal visit.")
            score += 20
        per_host = defaultdict(list)
        for c in cs:
            per_host[c["host"]].append(c["time"])
        beacon = next((b for b in (_beacon(ts) for ts in per_host.values()) if b), None)
        if beacon:
            why.append(f"Connects on a timer, about every {beacon:.0f} seconds: the heartbeat of remote-control malware (beaconing).")
            score += 25
        if dom:
            base = _base(dom)
            twin = next((k for k in known_bases if k != base and _skeleton(k) == _skeleton(base)), None)
            if twin:
                why.append(f"Looks like {twin}, which machines use every day, but isn't it.")
                score += 25
            label = dom.split(".")[0]
            if len(label) >= 12 and _entropy(label) > 3.5 and sum(ch.isdigit() for ch in label) >= 2:
                why.append("A random-looking name, like those generated by malware to find its control server.")
                score += 15
            if AI_SERVICE.search(dom) and dom not in approved:
                procs = sorted({c["process"] for c in cs if c["process"]})
                why.append("An AI service that isn't the approved one" + (f", called by {', '.join(procs[:2])}" if procs else "") +
                           ". Either data is going to an unapproved AI tool, or an AI agent on this machine is calling a model to decide what to do next.")
                score += 20
        if len(hosts) >= 5:
            why.append(f"Appeared on {len(hosts)} machines at once: more likely a planned rollout than an attack.")
            score -= 30
        score = max(0, min(100, score))
        procs = sorted({c["process"] for c in cs if c["process"]})
        findings.append({"score": score, "tone": "bad" if score >= 60 else "warn" if score >= 30 else "dim", "title": dest.replace(".", "[.]"),
                         "subtitle": f"{len(hosts)} machine(s), {len(cs)} connection(s)", "why": why,
                         "fields": [["Machines", ", ".join(hosts[:6])], ["First seen", cs[0]["time"].strftime("%Y-%m-%d %H:%M:%S")], ["Ports", ", ".join(map(str, sorted({c['port'] for c in cs})))],
                                    ["Sent", f"{sent:,} bytes"], ["Programs", ", ".join(procs[:3])], ["Address", cs[0]["ip"]]],
                         "technique": "T1071.001 Web protocols" if beacon else "T1567 Exfiltration over web service" if sent >= BIG_UPLOAD else "T1102 Web service" if AI_SERVICE.search(dom or "") else ""})
    findings.sort(key=lambda f: (-f["score"], f["title"]))
    return {
        "summary": f"{len(hist):,} connections of history to {len(known)} destinations; {len(now):,} today, {len(groups)} to places those machines never used before.",
        "verdict": {"level": "bad" if any(f["score"] >= 60 for f in findings) else "warn" if any(f["score"] >= 30 for f in findings) else "good",
                    "label": f"{sum(1 for f in findings if f['score'] >= 30)} new destination(s) worth a look" if findings else "No new destinations today",
                    "why": "Names are shown defanged ([.]) so nothing here is clickable."},
        "tiles": [[len(groups), "new destinations today", "warn" if groups else "good"], [sum(1 for f in findings if "Never seen" in f["why"][0]), "never seen anywhere", "bad"],
                  [sum(1 for f in findings if any("AI service" in w for w in f["why"])), "unapproved AI services", "bad"]],
        "findings": findings, "findings_title": "First seen today",
    }


def sample_csv() -> str:
    rng = random.Random(5)
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    hosts = [f"ws-{n:02d}" for n in range(1, 25)] + ["fin-laptop-07", "dev-07", "mkt-22"]
    normal = [("mail.corp.example", 443), ("files.corp.example", 443), ("intranet.corp.example", 443), ("login.cloud-office.example", 443),
              ("cdn.cloud-office.example", 443), ("updates.os-vendor.example", 443), ("ai-gateway.corp.example", 443), ("time.corp.example", 123)]
    rows = []

    def add(t, host, dom, ip, port, sent, proc):
        rows.append([t.strftime("%Y-%m-%dT%H:%M:%SZ"), host, dom, ip, port, sent, proc])

    for d in range(15):
        day = start + timedelta(days=d)
        for h in hosts:
            for _ in range(rng.randint(15, 25)):
                dom, port = rng.choice(normal)
                add(day + timedelta(hours=rng.randint(8, 18), minutes=rng.randint(0, 59), seconds=rng.randint(0, 59)), h, dom, f"192.0.2.{10 + normal.index((dom, port))}", port, rng.randint(500, 40000), "chrome.exe")
    today = start + timedelta(days=14)
    for n in range(30):  # a beacon every 60 seconds to a raw IP
        add(today + timedelta(hours=14, minutes=6 + n, seconds=rng.randint(0, 2)), "fin-laptop-07", "", "198.51.100.77", 443, 420, "upd.exe")
    add(today + timedelta(hours=11, minutes=30, seconds=2), "dev-07", "", "198.51.100.9", 443, 2_400_000, "bash.exe")
    add(today + timedelta(hours=11, minutes=30, seconds=9), "dev-07", "", "198.51.100.9", 443, 3_100_000, "curl.exe")
    for n in range(12):  # a script on a marketing machine calling an unapproved AI model API at 3am
        add(today + timedelta(hours=3, minutes=5, seconds=n * 17), "mkt-22", "api.genai-models.example", "203.0.113.50", 443, 9000, "python.exe")
    add(today + timedelta(hours=9, minutes=12), "ws-05", "login.c0rp.example", "203.0.113.66", 443, 2100, "chrome.exe")   # lookalike phishing page
    add(today + timedelta(hours=10, minutes=1), "ws-12", "xk7q9ztr2lmw4p.example", "203.0.113.77", 8443, 600, "svchost.exe")  # random-looking name, odd port
    for h in hosts[:14]:  # a new SaaS tool rolled out to many machines today
        add(today + timedelta(hours=9, minutes=rng.randint(0, 59)), h, "app.new-saas.example", "192.0.2.80", 443, 12000, "chrome.exe")
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "host", "dest_domain", "dest_ip", "dest_port", "bytes_out", "process"])
    w.writerows(sorted(rows))
    return out.getvalue()


SAMPLE_APPROVED = ["ai-gateway.corp.example"]


def _api(body):
    if body.get("sample"):
        return analyse(parse(sample_csv()), SAMPLE_APPROVED)
    t = body.get("records")
    if not isinstance(t, str):
        raise ValueError("Send connection logs as text (CSV or JSON).")
    approved = body.get("approved_ai") or []
    if not isinstance(approved, list):
        raise ValueError("approved_ai must be a list of domains")
    return analyse(parse(t), [str(a) for a in approved])


API = {"analyse": _api}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="List today's first-seen destinations, oddest first.")
    p.add_argument("file", nargs="?")
    p.add_argument("--approved-ai", action="append", default=[], help="An approved AI service domain (repeatable).")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    try:
        r = analyse(parse(Path(a.file).read_text(encoding="utf-8")), a.approved_ai) if a.file else analyse(parse(sample_csv()), SAMPLE_APPROVED)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2, default=str))
        return 0
    print(r["summary"])
    for f in r["findings"]:
        print(f"{f['score']:>3} {f['title']}: " + " ".join(f["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
