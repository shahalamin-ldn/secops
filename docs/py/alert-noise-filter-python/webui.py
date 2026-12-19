#!/usr/bin/env python3
"""Local web UI for the alert noise reduction filter.

Run `python webui.py`, then open the address it prints. The server only listens on this
computer. Accepted suppressions are kept in noise.local.json next to this file (or
SECOPS_NOISE_FILE), never in git.

Local tools get attacked too, so the server checks the Host and Origin headers, only accepts
JSON, limits request size and sends a strict Content-Security-Policy.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import noise

UI_DIR = Path(__file__).resolve().parent / "ui"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
}
MAX_BODY = 20 * 1024 * 1024 * 2 + 65536
FONTS_DIR = Path(__file__).resolve().parent.parent / "shared" / "fonts"  # shared by every tool
FONT_TYPES = {".woff2": "font/woff2", ".css": "text/css; charset=utf-8"}
FONT_FILES = {p.name for p in FONTS_DIR.glob("*") if p.suffix in FONT_TYPES} if FONTS_DIR.is_dir() else set()
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
STORE = noise.Store(os.environ.get("SECOPS_NOISE_FILE") or noise.DEFAULT_STORE)
APPROVED_ACTOR = "agent, approved by a person"
JSON_TYPE = "application/json; charset=utf-8"
_sample_cache = {}


def demo_text() -> str:
    return noise.sample_csv()


class Handler(BaseHTTPRequestHandler):
    server_version = "noise-filter-ui"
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


def _alerts(body):
    source = body.get("source", "sample")
    if source == "csv":
        if not isinstance(body.get("csv"), str):
            raise ValueError("Send the CSV text as csv.")
        alerts, problems = noise.read_csv(body["csv"])
        return alerts, problems, "your CSV"
    if source == "sample":
        if "alerts" not in _sample_cache:  # the same synthetic data for the whole run, so replays are comparable
            _sample_cache["alerts"] = noise.read_csv(noise.sample_csv())[0]
        return _sample_cache["alerts"], [], "a synthetic fortnight (made-up data)"
    raise ValueError("source must be csv or sample")


def _analyse(body):
    alerts, problems, label = _alerts(body)
    if not alerts:
        return _ok({"empty": True, "problems": problems, "source_label": label})
    accepted = [s for s in STORE.active() if s["status"] == "active"]
    result = noise.analyse(alerts, accepted)
    result.update(problems=problems, source_label=label, accepted=STORE.active())
    return _ok(result)


def _list(body):
    return _ok({"suppressions": STORE.active()})


def _accept(body):
    actor = APPROVED_ACTOR if body.get("actor") == APPROVED_ACTOR else "person"
    return _ok({"suppression": STORE.accept(body.get("suggestion"), body.get("owner", ""), body.get("reason", ""), body.get("days", noise.DEFAULT_DAYS), actor)})


def _retire(body):
    actor = APPROVED_ACTOR if body.get("actor") == APPROVED_ACTOR else "person"
    return _ok({"suppression": STORE.retire(body.get("id"), body.get("reason", ""), actor)})


def _export(body):
    items = [s for s in STORE.active() if s["status"] == "active"]
    if body.get("format") == "json":
        return 200, "application/json", json.dumps({"suppressions": items}, indent=2).encode("utf-8")
    if body.get("format") == "csv":
        out = io.StringIO()
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["id", "rule", "scope", "value", "usual_hours_utc", "max_per_hour", "owner", "reason", "expires"])
        for s in items:
            row = [s["id"], s["rule"], s["entity"], s["value"], " ".join(map(str, s["watch"]["hours"])), s["watch"]["max_per_hour"],
                   s["owner"], s["reason"], s["expires"]]
            w.writerow(["'" + str(c) if str(c)[:1] in ("=", "+", "-", "@") else c for c in row])
        return 200, "text/csv; charset=utf-8", out.getvalue().encode("utf-8")
    raise ValueError("format must be json or csv")


def _sample_csv(body):
    return 200, "text/csv; charset=utf-8", noise.sample_csv().encode("utf-8")


# Every action the UI (or the toolbox) can call: name -> function(body) -> (status, content type, bytes).
ACTIONS = {"analyse": _analyse, "list": _list, "accept": _accept, "retire": _retire, "export": _export, "sample_csv": _sample_csv}


def run_action(action: str, body) -> tuple[int, str, bytes]:
    """Run one action on an already-parsed JSON body. Used by this server and by the toolbox."""
    if action not in ACTIONS:
        return _error(404, "Not found.")
    if not isinstance(body, dict):
        return _error(400, "Send a JSON object.")
    try:
        return ACTIONS[action](body)
    except PermissionError as exc:
        return _error(422, str(exc))
    except LookupError as exc:
        return _error(404, str(exc))
    except (ValueError, TypeError, RuntimeError) as exc:
        return _error(400, str(exc))
    except Exception:  # never leak internals to the page
        return _error(500, "Something went wrong.")


def make_server(port: int = 8771) -> ThreadingHTTPServer:
    """Create the server, bound to this computer only."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    actual = server.server_address[1]
    server.allowed_hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    return server


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Local web UI for the alert noise filter.")
    p.add_argument("--port", type=int, default=8771)
    p.add_argument("--no-browser", action="store_true", help="Do not open a browser tab.")
    args = p.parse_args(argv)
    try:
        server = make_server(args.port)
    except OSError as exc:
        print(f"error: cannot listen on port {args.port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"Noise filter UI running at {url} (this computer only). Press Ctrl+C to stop.")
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
