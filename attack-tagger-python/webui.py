#!/usr/bin/env python3
"""Local web UI for the ATT&CK tagger.

Run `python webui.py`, then open the address it prints. The server only listens on this
computer, and nothing you paste is sent anywhere else.

Local tools get attacked too (a web page you visit can try to talk to a server on
localhost), so the server checks the Host and Origin headers, only accepts JSON, limits
request size and sends a strict Content-Security-Policy.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import attack_tagger
from samples import demo_text

UI_DIR = Path(__file__).resolve().parent / "ui"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
}
MAX_BODY = attack_tagger.MAX_INPUT_CHARS * 4 + 65536  # worst case: 4 bytes per character, plus options
FONTS_DIR = Path(__file__).resolve().parent.parent / "shared" / "fonts"  # shared by every tool
FONT_TYPES = {".woff2": "font/woff2", ".css": "text/css; charset=utf-8"}
FONT_FILES = {p.name for p in FONTS_DIR.glob("*") if p.suffix in FONT_TYPES} if FONTS_DIR.is_dir() else set()
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
EXPORTS = {
    "text": ("text/plain; charset=utf-8", lambda r, k: attack_tagger.to_text(r, k)),
    "csv": ("text/csv; charset=utf-8", lambda r, k: attack_tagger.to_csv(r, k)),
    "navigator": ("application/json", lambda r, k: json.dumps(attack_tagger.to_navigator(r, k), indent=2)),
    "json": ("application/json", lambda r, k: json.dumps(
        {**r, "suggestions": [s for s in r["suggestions"] if k is None or s["id"] in k]}, indent=2)),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "attack-tagger-ui"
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


def _error(status: int, message: str):
    return status, "application/json; charset=utf-8", json.dumps({"error": message}).encode("utf-8")


def _analyse(body):
    """Validate the body and tag the text. Returns (result, None) or (None, error response)."""
    if not isinstance(body.get("text"), str) or not isinstance(body.get("options", {}), dict):
        return None, _error(400, 'Send JSON like {"text": "...", "options": {}}.')
    options = body.get("options", {})
    try:
        return attack_tagger.tag(body["text"], include_possible=bool(options.get("include_possible", True))), None
    except ValueError as exc:
        return None, _error(413, str(exc))
    except Exception:  # never leak internals to the page
        return None, _error(500, "Something went wrong while analysing the text.")


def _tag(body):
    result, err = _analyse(body)
    if err:
        return err
    return 200, "application/json; charset=utf-8", json.dumps(result).encode("utf-8")


def _export(body):
    result, err = _analyse(body)
    if err:
        return err
    fmt = body.get("format")
    keep = body.get("keep")
    if fmt not in EXPORTS or not (keep is None or (isinstance(keep, list) and all(isinstance(k, str) for k in keep))):
        return _error(400, "Choose a format (text, csv, navigator or json) and a list of IDs to keep.")
    content_type, render = EXPORTS[fmt]
    return 200, content_type, render(result, None if keep is None else set(keep)).encode("utf-8")


# Every action the UI (or the toolbox) can call: name -> function(body) -> (status, content type, bytes).
# The security checks on the request itself (host, origin, JSON, size) happen before this.
ACTIONS = {"tag": _tag, "export": _export}


def run_action(action: str, body) -> tuple[int, str, bytes]:
    """Run one action on an already-parsed JSON body. Used by this server and by the toolbox."""
    if action not in ACTIONS:
        return _error(404, "Not found.")
    if not isinstance(body, dict):
        return _error(400, "Send a JSON object.")
    return ACTIONS[action](body)


def make_server(port: int = 8766) -> ThreadingHTTPServer:
    """Create the server, bound to this computer only."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    actual = server.server_address[1]
    server.allowed_hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    return server


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Local web UI for the ATT&CK tagger.")
    p.add_argument("--port", type=int, default=8766)
    p.add_argument("--no-browser", action="store_true", help="Do not open a browser tab.")
    args = p.parse_args(argv)
    try:
        server = make_server(args.port)
    except OSError as exc:
        print(f"error: cannot listen on port {args.port}: {exc}", file=sys.stderr)
        return 2
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"ATT&CK Tagger UI running at {url} (this computer only). Press Ctrl+C to stop.")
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
