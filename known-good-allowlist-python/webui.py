#!/usr/bin/env python3
"""Local web UI for the known-good allowlist manager.

Run `python webui.py`, then open the address it prints. The server only listens on this
computer. The allowlist is kept in allowlist.local.json next to this file (or the file named
by the SECOPS_ALLOWLIST_FILE environment variable), which is never committed to git.

Local tools get attacked too (a web page you visit can try to talk to a server on
localhost), so the server checks the Host and Origin headers, only accepts JSON, limits
request size and sends a strict Content-Security-Policy.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import allowlist
from samples import SAMPLE_ENTRIES, demo_text

UI_DIR = Path(__file__).resolve().parent / "ui"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
}
MAX_BODY = allowlist.MAX_TEXT * 4 + 65536  # worst case: 4 bytes per character, plus fields
FONTS_DIR = Path(__file__).resolve().parent.parent / "shared" / "fonts"  # shared by every tool
FONT_TYPES = {".woff2": "font/woff2", ".css": "text/css; charset=utf-8"}
FONT_FILES = {p.name for p in FONTS_DIR.glob("*") if p.suffix in FONT_TYPES} if FONTS_DIR.is_dir() else set()
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
STORE = allowlist.Store(os.environ.get("SECOPS_ALLOWLIST_FILE") or allowlist.DEFAULT_STORE)
ACTORS = {"person", "agent, approved by a person"}
JSON_TYPE = "application/json; charset=utf-8"


class Handler(BaseHTTPRequestHandler):
    server_version = "allowlist-ui"
    sys_version = ""

    def log_message(self, fmt, *args):  # never log request contents
        pass

    def _send(self, status, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, payload):
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "").lower() in self.server.allowed_hosts

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "Unexpected Host header."})
        path = self.path.split("?", 1)[0]
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if path.startswith("/fonts/"):
            name = path[len("/fonts/"):]
            if name not in FONT_FILES:  # only files that exist in shared/fonts, so no path tricks
                return self._json(404, {"error": "Not found."})
            return self._send(200, (FONTS_DIR / name).read_bytes(), FONT_TYPES[Path(name).suffix])
        if path == "/sample.txt":
            return self._send(200, demo_text().encode("utf-8"), "text/plain; charset=utf-8")
        entry = STATIC.get(path)
        if entry is None:
            return self._json(404, {"error": "Not found."})
        name, content_type = entry
        self._send(200, (UI_DIR / name).read_bytes(), content_type)

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "Unexpected Host header."})
        action = self.path[len("/api/"):] if self.path.startswith("/api/") else None
        if action not in ACTIONS:
            return self._json(404, {"error": "Not found."})
        origin = self.headers.get("Origin")
        if origin is not None and origin != f"http://{self.headers.get('Host', '')}":
            return self._json(403, {"error": "Cross-site requests are not allowed."})
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            return self._json(415, {"error": "Send the request as application/json."})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._json(411, {"error": "Content-Length is required."})
        if length < 0 or length > MAX_BODY:
            return self._json(413, {"error": "Request is too large."})
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except ValueError:
            body = None
        status, content_type, payload = run_action(action, body)
        self._send(status, payload, content_type)


def _error(status: int, message: str, **extra):
    return status, JSON_TYPE, json.dumps({"error": message, **extra}).encode("utf-8")


def _ok(payload):
    return 200, JSON_TYPE, json.dumps(payload).encode("utf-8")


def _actor(body) -> str:
    # Only the toolbox sets this, when a person has approved an agent's request.
    actor = body.get("actor", "person")
    return actor if actor in ACTORS else "person"


def _proposal(body) -> dict:
    keys = ("type", "value", "reason", "owner", "days", "ticket", "acknowledge_risks")
    return {k: body[k] for k in keys if k in body}


def _list(body):
    entries = STORE.entries()
    return _ok({"entries": entries, "summary": allowlist.summary(entries)})


def _check(body):
    if isinstance(body.get("values"), list) and all(isinstance(v, str) for v in body["values"]):
        if len(body["values"]) > allowlist.MAX_VALUES:
            return _error(413, "Too many values.")
        values = list(dict.fromkeys(allowlist.classify_value(v) for v in body["values"] if v.strip()))
    elif isinstance(body.get("text"), str):
        values = allowlist.extract_values(body["text"])
    else:
        return _error(400, 'Send {"text": "..."} or {"values": ["..."]}.')
    results = STORE.check(values)
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    counts["flagged"] = sum(1 for r in results if r.get("notes"))
    return _ok({"results": results, "summary": counts})


def _lint(body):
    return _ok(STORE.lint(_proposal(body)))


def _add(body):
    return _ok({"entry": STORE.add(_proposal(body), actor=_actor(body))})


def _retire(body):
    return _ok({"entry": STORE.retire(body.get("id"), body.get("reason", ""), actor=_actor(body))})


def _renew(body):
    return _ok({"entry": STORE.renew(body.get("id"), body.get("days"), body.get("reason", ""), actor=_actor(body))})


def _history(body):
    return _ok({"history": STORE.history()})


def _export(body):
    fmt = body.get("format")
    entries = STORE.entries()
    if fmt == "csv":
        return 200, "text/csv; charset=utf-8", allowlist.to_csv(entries).encode("utf-8")
    if fmt == "json":
        return 200, "application/json", json.dumps({"entries": entries, "history": STORE.history(2000)}, indent=2).encode("utf-8")
    return _error(400, "Choose a format: csv or json.")


def _load_sample(body):
    return _ok({"added": STORE.load_sample(SAMPLE_ENTRIES, actor=_actor(body))})


# Every action the UI (or the toolbox) can call: name -> function(body) -> (status, content type, bytes).
# The security checks on the request itself (host, origin, JSON, size) happen before this.
ACTIONS = {"list": _list, "check": _check, "lint": _lint, "add": _add, "retire": _retire, "renew": _renew,
           "history": _history, "export": _export, "load_sample": _load_sample}


def run_action(action: str, body) -> tuple[int, str, bytes]:
    """Run one action on an already-parsed JSON body. Used by this server and by the toolbox."""
    if action not in ACTIONS:
        return _error(404, "Not found.")
    if not isinstance(body, dict):
        return _error(400, "Send a JSON object.")
    try:
        return ACTIONS[action](body)
    except PermissionError as exc:  # the rules said no: explain why
        return _error(422, str(exc))
    except LookupError as exc:
        return _error(404, str(exc))
    except (ValueError, TypeError) as exc:
        return _error(400, str(exc))
    except Exception:  # never leak internals to the page
        return _error(500, "Something went wrong.")


def make_server(port: int = 8767) -> ThreadingHTTPServer:
    """Create the server, bound to this computer only."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    actual = server.server_address[1]
    server.allowed_hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    return server


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Local web UI for the allowlist manager.")
    p.add_argument("--port", type=int, default=8767)
    p.add_argument("--no-browser", action="store_true", help="Do not open a browser tab.")
    args = p.parse_args(argv)
    try:
        server = make_server(args.port)
    except OSError as exc:
        print(f"error: cannot listen on port {args.port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Allowlist manager UI running at {url} (this computer only). Press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
