#!/usr/bin/env python3
"""Local web UI for the alert SLA timer and major-incident room.

Run `python webui.py`, then open the address it prints. The server only listens on this
computer. The queue is kept in sla.local.json next to this file (or the file named by the
SECOPS_SLA_FILE environment variable), which is never committed to git.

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

import sla
from samples import SAMPLE_ALERTS, demo_text

UI_DIR = Path(__file__).resolve().parent / "ui"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
}
MAX_BODY = 64 * 1024
FONTS_DIR = Path(__file__).resolve().parent.parent / "shared" / "fonts"  # shared by every tool
FONT_TYPES = {".woff2": "font/woff2", ".css": "text/css; charset=utf-8"}
FONT_FILES = {p.name for p in FONTS_DIR.glob("*") if p.suffix in FONT_TYPES} if FONTS_DIR.is_dir() else set()
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
STORE = sla.Store(os.environ.get("SECOPS_SLA_FILE") or sla.DEFAULT_STORE)
APPROVED_ACTOR = "agent, approved by a person"
JSON_TYPE = "application/json; charset=utf-8"


class Handler(BaseHTTPRequestHandler):
    server_version = "sla-timer-ui"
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


def _who(body):
    """Who did it. When the toolbox runs an agent's approved request, that is recorded too."""
    who = body.get("who")
    if body.get("actor") == APPROVED_ACTOR:
        return f"{who or 'agent'} ({APPROVED_ACTOR})"[:60]
    return who


def _status(body):
    return _ok(STORE.status())


def _banner(body):
    return _ok(STORE.banner())


def _suggest(body):
    return _ok(sla.suggest_severity(body.get("text", "")))


def _create(body):
    return _ok({"alert": STORE.create(body.get("title"), body.get("source", ""), body.get("severity"),
                                      body.get("description", ""), body.get("detected_minutes_ago", 0), _who(body))})


def _acknowledge(body):
    return _ok({"alert": STORE.acknowledge(body.get("id"), _who(body))})


def _resolve(body):
    return _ok({"alert": STORE.resolve(body.get("id"), body.get("resolution"), _who(body))})


def _set_severity(body):
    return _ok({"alert": STORE.set_severity(body.get("id"), body.get("severity"), body.get("reason"), _who(body))})


def _note(body):
    return _ok({"alert": STORE.note(body.get("id"), body.get("text"), _who(body))})


def _declare(body):
    return _ok({"incident": STORE.declare(body.get("alert_id"), body.get("title"), body.get("commander"), _who(body))})


def _post(body):
    return _ok({"incident": STORE.post(body.get("id"), body.get("text"), body.get("kind", "update"), _who(body))})


def _assign(body):
    return _ok({"incident": STORE.assign(body.get("id"), body.get("commander"), _who(body))})


def _check(body):
    return _ok({"incident": STORE.check(body.get("id"), body.get("item"), body.get("done", True), _who(body))})


def _flag_personal_data(body):
    return _ok({"incident": STORE.flag_personal_data(body.get("id"), _who(body))})


def _stand_down(body):
    return _ok({"incident": STORE.stand_down(body.get("id"), body.get("summary"), _who(body))})


def _load_sample(body):
    return _ok({"added": STORE.load_sample(SAMPLE_ALERTS, _who(body))})


# Every action the UI (or the toolbox) can call: name -> function(body) -> (status, content type, bytes).
# The security checks on the request itself (host, origin, JSON, size) happen before this.
ACTIONS = {"status": _status, "banner": _banner, "suggest": _suggest, "create": _create, "acknowledge": _acknowledge,
           "resolve": _resolve, "set_severity": _set_severity, "note": _note, "declare": _declare, "post": _post,
           "assign": _assign, "check": _check, "flag_personal_data": _flag_personal_data, "stand_down": _stand_down,
           "load_sample": _load_sample}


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


def make_server(port: int = 8768) -> ThreadingHTTPServer:
    """Create the server, bound to this computer only."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    actual = server.server_address[1]
    server.allowed_hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    return server


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Local web UI for the alert SLA timer.")
    p.add_argument("--port", type=int, default=8768)
    p.add_argument("--no-browser", action="store_true", help="Do not open a browser tab.")
    args = p.parse_args(argv)
    try:
        server = make_server(args.port)
    except OSError as exc:
        print(f"error: cannot listen on port {args.port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Alert SLA timer UI running at {url} (this computer only). Press Ctrl+C to stop.")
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
