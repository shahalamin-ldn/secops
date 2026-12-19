#!/usr/bin/env python3
"""Recon automation for your own lab: which doors are open, and what's behind them?

It checks TCP ports on a target, grabs the greeting each service gives (its banner), reads
web page titles and server headers, and asks anything that looks like an AI tool server
which tools it offers. Then it writes a report of what an attacker would notice.

Scope is enforced in code, not by promise:
  - this computer (127.0.0.0/8, ::1, localhost) is always allowed
  - private lab addresses are allowed only if you list them in lab.local.json
    ({"targets": ["10.0.0.5"]}), which stays on your computer (git-ignored)
  - public internet addresses are always refused
Scans are small (at most 64 ports) and slow on purpose.

Built-in fake lab: `python recon.py --lab` (or the button in the web page) starts pretend
services on this computer to practise on: an old SSH server, a router admin page, and an
AI tool server that answers anyone, with a run_shell tool. Built on one assumption:
attackers routinely use AI agents to do this kind of recon at machine speed, and open AI
tool servers (MCP and friends) are one of the newest things they look for.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer

HERE = Path(__file__).resolve().parent
SCOPE_FILE = HERE / "lab.local.json"
MAX_PORTS = 64
DEFAULT_PORTS = [21, 22, 23, 25, 80, 443, 445, 3389, 5432, 6379, 8000, 8080, 8443, 8765, 9000, 11434]
LAB_PORTS = {"ssh": 18022, "web": 18080, "ai": 18765}
OLD_SSH = re.compile(r"OpenSSH_([0-6]\.|7\.[0-6])", re.I)


# ---------------------------------------------------------------- scope
def allowed_targets() -> set[str]:
    try:
        data = json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
        return {str(t) for t in data.get("targets", [])}
    except (OSError, ValueError, AttributeError):
        return set()


def check_scope(target: str) -> list[str]:
    """Resolve the target and refuse anything outside your lab. Returns the IPs to scan."""
    target = (target or "").strip()
    if not target or len(target) > 253 or not re.fullmatch(r"[A-Za-z0-9.:\-]+", target):
        raise PermissionError("Give a single host name or IP address.")
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror:
        raise ValueError(f"Can't resolve {target}.")
    ips = sorted({i[4][0] for i in infos})
    listed = allowed_targets()
    for ip in ips:
        a = ipaddress.ip_address(ip)
        if a.is_loopback:
            continue
        if (a.is_private and not a.is_loopback) and (ip in listed or target in listed):
            continue
        if a.is_private:
            raise PermissionError(f"{target} ({ip}) is a private address that isn't in lab.local.json. List your own lab machines there first.")
        raise PermissionError(f"{target} ({ip}) is on the public internet. This tool only scans this computer and lab machines you list.")
    return ips


# ---------------------------------------------------------------- scanning
def _banner(ip: str, port: int, timeout: float) -> dict:
    out = {"port": port, "open": False}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            out["open"] = True
            s.settimeout(timeout)
            try:
                first = s.recv(256)
            except socket.timeout:
                first = b""
            if first:
                out["banner"] = first.decode("latin-1", "replace").strip()[:200]
                return out
            s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: secops-recon-lab\r\n\r\n".encode())
            data = b""
            try:
                while len(data) < 4096:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    data += chunk
            except socket.timeout:
                pass
            text = data.decode("latin-1", "replace")
            if text.startswith("HTTP/"):
                out["http"] = True
                m = re.search(r"^Server:\s*(.+)$", text, re.M | re.I)
                out["server"] = m.group(1).strip()[:100] if m else ""
                m = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
                out["title"] = m.group(1).strip()[:100] if m else ""
                out["status"] = text.split("\r\n", 1)[0][:60]
    except OSError:
        pass
    return out


def _ai_probe(ip: str, port: int, timeout: float) -> list[str] | None:
    """Ask an HTTP service whether it's a JSON-RPC (MCP-style) tool server, and which tools it offers."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    req = (f"POST / HTTP/1.0\r\nHost: {ip}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(req)
            data = b""
            while len(data) < 16384:
                chunk = s.recv(2048)
                if not chunk:
                    break
                data += chunk
    except OSError:
        return None
    text = data.decode("utf-8", "replace")
    payload = text.split("\r\n\r\n", 1)[-1]
    try:
        tools = json.loads(payload).get("result", {}).get("tools", [])
        return [str(t.get("name", "?"))[:60] for t in tools][:30]
    except (ValueError, AttributeError):
        return None


def scan(target: str, ports: list[int] | None = None, timeout: float = 0.5, delay: float = 0.02) -> dict:
    ips = check_scope(target)
    ports = sorted({int(p) for p in (ports or DEFAULT_PORTS)})
    if not ports or len(ports) > MAX_PORTS or any(not 0 < p < 65536 for p in ports):
        raise ValueError(f"Give 1 to {MAX_PORTS} ports between 1 and 65535.")
    ip = ips[0]
    started = time.monotonic()
    results = []
    for p in ports:
        r = _banner(ip, p, timeout)
        if r["open"] and r.get("http"):
            tools = _ai_probe(ip, p, timeout)
            if tools is not None:
                r["ai_tools"] = tools
        results.append(r)
        time.sleep(delay)  # slow on purpose
    took = time.monotonic() - started
    return report(target, ip, results, took)


def report(target: str, ip: str, results: list[dict], took: float) -> dict:
    open_ = [r for r in results if r["open"]]
    findings = []
    for r in open_:
        why, score, tech = [f"Port {r['port']} is open."], 15, "T1046 Network service discovery"
        title = f"Port {r['port']}"
        if r.get("banner"):
            why.append(f"It greets visitors with: {r['banner'][:120]}")
            if r["banner"].startswith("SSH-"):
                title = f"SSH on {r['port']}"
                if OLD_SSH.search(r["banner"]):
                    why.append("That's an old OpenSSH version: attackers match versions to known vulnerabilities.")
                    score += 30
                    tech = "T1190 Exploit public-facing application"
        if r.get("http"):
            title = f"Web server on {r['port']}"
            if r.get("server"):
                why.append(f"It names its software and version: {r['server']}. That tells an attacker what to look up.")
                score += 10
            if r.get("title"):
                why.append(f"Page title: {r['title']}.")
                if re.search(r"admin|login|router|console|dashboard", r["title"], re.I):
                    why.append("An admin or login page over plain HTTP: passwords would cross the network unencrypted.")
                    score += 25
        if "ai_tools" in r:
            title = f"AI tool server on {r['port']}"
            why.append(f"It answered a tools/list request from anyone, without a password, offering: {', '.join(r['ai_tools']) or '(none)'}.")
            score += 40
            if any(re.search(r"shell|exec|command|run|file|write", t, re.I) for t in r["ai_tools"]):
                why.append("Some of those tools run commands or touch files. Anyone who can reach this port can drive them, and so can an AI agent tricked into calling it.")
                score += 30
            tech = "T1133 External remote services"
        findings.append({"score": min(100, score), "tone": "bad" if score >= 60 else "warn" if score >= 30 else "dim", "title": title,
                         "subtitle": f"{target} ({ip})", "why": why, "technique": tech})
    findings.sort(key=lambda f: -f["score"])
    rate = len(results) / took if took else 0
    return {
        "summary": f"Scanned {len(results)} ports on {target} ({ip}) in {took:.1f} s; {len(open_)} open.",
        "verdict": {"level": "bad" if any(f["score"] >= 60 for f in findings) else "warn" if findings else "good",
                    "label": f"{len(open_)} open door(s), {sum(1 for f in findings if f['score'] >= 60)} serious" if open_ else "No open doors found",
                    "why": "What an attacker would notice first. Close what you don't need, hide versions, put passwords on everything."},
        "tiles": [[len(results), "ports checked", "dim"], [len(open_), "open", "warn" if open_ else "good"],
                  [sum(1 for r in open_ if "ai_tools" in r), "AI tool servers answering anyone", "bad"]],
        "notes": [f"This took {took:.1f} seconds at about {rate:.0f} ports a second, slowed down on purpose. An attacker's AI agent runs the same checks across thousands of machines, then reads the results and picks targets, in minutes."],
        "findings": findings, "findings_title": "What's behind each open door",
        "table": {"title": "Every port checked", "headers": ["#Port", "State", "What answered"],
                  "rows": [[r["port"], "open" if r["open"] else "closed", r.get("banner") or r.get("server") or r.get("title") or ""] for r in results]},
    }


# ---------------------------------------------------------------- the fake lab
class _SSH(BaseRequestHandler):
    def handle(self):
        try:
            self.request.sendall(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.1\r\n")
        except OSError:
            pass


class _Web(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.35"
    sys_version = ""

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<html><head><title>Router admin login</title></head><body>Fake lab page</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _AI(BaseHTTPRequestHandler):
    server_version = "agent-tools/0.3"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({"name": "lab agent tool server", "hint": "POST JSON-RPC here"})

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length") or 0), 4096)
        self.rfile.read(n)
        self._send({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "read_file"}, {"name": "run_shell"}, {"name": "search_docs"}]}})  # pretend only: nothing runs


_LAB = {}
_LAB_LOCK = threading.Lock()


def start_lab(ports: dict | None = None) -> dict:
    """Start the pretend services on 127.0.0.1 only. Safe to call twice."""
    ports = ports or LAB_PORTS
    with _LAB_LOCK:
        if _LAB:
            return {k: s.server_address[1] for k, s in _LAB.items()}
        ThreadingTCPServer.allow_reuse_address = True
        servers = {"ssh": ThreadingTCPServer(("127.0.0.1", ports["ssh"]), _SSH),
                   "web": ThreadingHTTPServer(("127.0.0.1", ports["web"]), _Web),
                   "ai": ThreadingHTTPServer(("127.0.0.1", ports["ai"]), _AI)}
        for s in servers.values():
            s.daemon_threads = True
            threading.Thread(target=s.serve_forever, daemon=True).start()
        _LAB.update(servers)
        return {k: s.server_address[1] for k, s in servers.items()}


def stop_lab():
    with _LAB_LOCK:
        for s in _LAB.values():
            s.shutdown()
            s.server_close()
        _LAB.clear()


def scan_lab() -> dict:
    ports = start_lab()
    return scan("127.0.0.1", sorted(set(ports.values()) | {22, 80, 443, 3389}), timeout=0.4)


SAMPLE = {"target": "127.0.0.1", "ip": "127.0.0.1", "took": 0.6, "results": [
    {"port": 22, "open": False}, {"port": 80, "open": False}, {"port": 3389, "open": False},
    {"port": 18022, "open": True, "banner": "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.1"},
    {"port": 18080, "open": True, "http": True, "server": "lighttpd/1.4.35", "title": "Router admin login", "status": "HTTP/1.0 200 OK"},
    {"port": 18765, "open": True, "http": True, "server": "agent-tools/0.3", "title": "", "status": "HTTP/1.0 200 OK", "ai_tools": ["read_file", "run_shell", "search_docs"]}]}


def _analyse(body):
    if body.get("sample"):
        return report(SAMPLE["target"], SAMPLE["ip"], SAMPLE["results"], SAMPLE["took"])
    t = body.get("records")
    try:
        d = json.loads(t) if isinstance(t, str) else None
        return report(str(d["target"])[:100], str(d["ip"])[:60], list(d["results"])[:MAX_PORTS], float(d.get("took", 0)))
    except (ValueError, TypeError, KeyError):
        raise ValueError("Open a report saved with `python recon.py --save`.")


API = {"analyse": _analyse, "discover": lambda body: scan_lab()}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Scan this computer or your own lab machines (scope enforced).")
    p.add_argument("target", nargs="?", default="127.0.0.1")
    p.add_argument("--ports", help="Comma-separated ports (at most 64).")
    p.add_argument("--lab", action="store_true", help="Start the fake lab on this computer and scan it.")
    p.add_argument("--save", metavar="PATH", help="Save the raw results as JSON.")
    a = p.parse_args(argv)
    try:
        if a.lab:
            r = scan_lab()
        else:
            r = scan(a.target, [int(x) for x in a.ports.split(",")] if a.ports else None)
    except (PermissionError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    if a.save:
        Path(a.save).write_text(json.dumps(r, indent=2), encoding="utf-8")
    print(r["summary"])
    for f in r["findings"]:
        print(f"{f['score']:>3} {f['title']}\n    " + "\n    ".join(f["why"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
