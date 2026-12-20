"""The toolbox web servers: one for people (homepage and tools), and a separate one for agents.

People's door (default port 8700)
  GET  /                          homepage
  GET  /api/tools                 tool cards, workflow stages, roadmap, agent rules
  GET  /api/health/<tool>         runs the tool's built-in self-test and times it
  GET  /api/audit?after=N         audit log entries after N
  GET  /api/approvals             agent requests waiting for a person
  POST /api/approvals/<id>        approve or reject one          {"decision": "approve" | "reject"}
  GET  /api/banners               urgent news from tools (an active major incident, breached alerts)
  POST /api/gateway/close         the kill switch: close the agents' door until restart
  GET  /tools/<tool>/...          the tool's own web page, served inside the toolbox
  POST /tools/<tool>/api/<action> what that page calls

Agents' door (default port 8701, only with --agent-gateway)
  GET  /agent/tools               the tools an agent may see (MCP tools/list shape)
  POST /agent/call                ask for a tool to run          {"tool": "...", "input": {...}}
  GET  /agent/requests/<id>       the outcome of a request that needed approval

Why two doors: an agent should be able to reach the gateway and nothing else. With its own
port, a container or firewall rule can let the agent reach 8701 only, so it cannot use the
people's door to call tools directly or approve its own requests.

Security on both: 127.0.0.1 only; Host header checked (stops DNS rebinding); JSON only;
size caps; strict Content-Security-Policy. People's POSTs must carry our own Origin.
The agents' door needs a token printed at start-up, refuses browsers, is rate-limited,
checks input against each tool's schema, applies policy.py, queues anything that changes
something for a person, and marks and scans everything it returns.
"""
from __future__ import annotations

import hmac
import json
import secrets
import shutil
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import policy
from .audit import AuditLog
from .registry import STAGES, TOOLBOX_DIR, load_roadmap, load_tools

UI_DIR = TOOLBOX_DIR / "ui"
FONTS_DIR = TOOLBOX_DIR.parent / "shared" / "fonts"  # shared by every tool
FONT_TYPES = {".woff2": "font/woff2", ".css": "text/css; charset=utf-8"}
FONT_FILES = {p.name for p in FONTS_DIR.glob("*") if p.suffix in FONT_TYPES} if FONTS_DIR.is_dir() else set()
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}
HOME_FILES = {"/": "index.html", "/app.js": "app.js", "/style.css": "style.css", "/theme.js": "theme.js", "/warden.js": "warden.js"}
TOOL_FILES = {"": "index.html", "index.html": "index.html", "app.js": "app.js", "style.css": "style.css", "theme.js": "theme.js",
              "kit.js": "kit.js", "base.css": "base.css"}  # kit.js and base.css: shared helpers in newer tools
AGENT_CALLS_PER_MINUTE = 60
RISKY_WINDOW_SECONDS = 300  # a change request this soon after risky tool output gets a warning on its approval card
MAX_PENDING = 20
APPROVAL_TTL_SECONDS = 15 * 60
APPROVED_ACTOR = "agent, approved by a person"
JSON_TYPE = "application/json; charset=utf-8"


class Toolbox:
    """Everything the handlers need, built once at start-up and shared by both doors."""

    def __init__(self, agent_gateway: bool = False, root: Path | None = None):
        self.tools, self.problems = load_tools(root) if root else load_tools()
        self.by_id = {t.id: t for t in self.tools}
        self.roadmap = load_roadmap(self.tools)
        self.audit = AuditLog()
        self.gateway_open = agent_gateway
        self.gateway_killed_at: str | None = None
        self.last_risky: dict | None = None  # the latest agent read whose output looked like a prompt injection
        self.gateway_port: int | None = None
        self.agent_token = secrets.token_urlsafe(24) if agent_gateway else None
        self._agent_calls: deque[float] = deque()
        self._rate_lock = threading.Lock()
        self.requests: dict[str, dict] = {}
        self._req_lock = threading.Lock()
        ioc = self.by_id.get("ioc-extractor")
        self.scanner = getattr(ioc.module, "ioc_extractor", None) if ioc and ioc.runnable else None
        self.max_body = max([t.max_body for t in self.tools if t.runnable] + [65536]) + 4096

    def catalogue(self) -> dict:
        return {
            "stages": STAGES,
            "tools": [{**t.public(), "agent": policy.describe(t)} for t in self.tools],
            "planned": self.roadmap,
            "problems": self.problems,
            "gateway": {"open": self.gateway_open, "killed_at": self.gateway_killed_at, "port": self.gateway_port, "calls_per_minute": AGENT_CALLS_PER_MINUTE,
                        "listed_for_agents": len(policy.mcp_tools(self.tools)),
                        "approval_minutes": APPROVAL_TTL_SECONDS // 60},
        }

    def health(self, tool) -> dict:
        if tool.manifest["runtime"] == "powershell":
            found = shutil.which("pwsh") is not None
            return {"state": "script", "detail": "PowerShell 7 found" if found else "Run it in PowerShell 7 (pwsh)"}
        if not tool.runnable:
            return {"state": "failed", "detail": "Not loaded"}
        probes = [(n, a["probe"]) for n, a in tool.actions.items() if "probe" in a and a["effect"] == "read"]
        if not probes:
            return {"state": "ready", "detail": "Loaded (no self-test defined)", "ms": 0}
        start = time.perf_counter()
        for name, probe in probes:
            try:
                status, _, _ = tool.run(name, dict(probe))
            except Exception:
                status = 500
            if status != 200:
                return {"state": "failed", "detail": f"Self-test of {name} returned {status}"}
        ms = (time.perf_counter() - start) * 1000
        return {"state": "ready", "detail": "Self-test passed", "ms": round(ms, 1)}

    def allow_agent_call(self) -> bool:
        now = time.monotonic()
        with self._rate_lock:
            while self._agent_calls and now - self._agent_calls[0] > 60:
                self._agent_calls.popleft()
            if len(self._agent_calls) >= AGENT_CALLS_PER_MINUTE:
                return False
            self._agent_calls.append(now)
            return True

    def banners(self) -> list[dict]:
        """Ask tools that have something urgent to say (an active major incident, breached alerts)."""
        out = []
        for tool in self.tools:
            action = tool.manifest.get("banner")
            if not action or not tool.runnable:
                continue
            try:
                status, ctype, payload = tool.run(action, {})
                data = json.loads(payload) if status == 200 and ctype.startswith("application/json") else {}
            except Exception:
                data = {}
            if data.get("level"):
                out.append({**data, "tool": tool.id, "tool_name": tool.manifest["name"],
                            "link": f"tools/{tool.id}/" if tool.public()["ui"] else None})
        return out

    def kill_gateway(self) -> tuple[int, dict]:
        """The kill switch. Closes the agents' door for the rest of this run and cancels waiting requests."""
        with self._req_lock:
            if not self.gateway_open:
                return 409, {"error": "The agent gateway is already closed."}
            self.gateway_open = False
            self.gateway_killed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            cancelled = 0
            for req in self.requests.values():
                if req["status"] == "pending":
                    req["status"] = "cancelled"
                    cancelled += 1
        self.audit.record(actor="person", tool="gateway", action="kill switch", effect="write", decision="allowed",
                          status=200, ms=0, bytes_in=0,
                          note=f"Agent gateway closed. {cancelled} waiting requests cancelled. Restart the toolbox to reopen.")
        return 200, {"closed": True, "cancelled": cancelled}

    # ---- approvals ----------------------------------------------------------
    def _expire_old(self) -> None:
        now = time.time()
        for req in self.requests.values():
            if req["status"] == "pending" and now - req["created_at"] > APPROVAL_TTL_SECONDS:
                req["status"] = "expired"
                self.audit.record(actor="agent", tool=req["tool"], action=req["action"], effect="write",
                                  decision="expired", status=410, ms=0, bytes_in=0,
                                  note=f"No one approved request {req['id']} in time")

    def queue(self, tool, action: str, args: dict, size: int) -> dict | None:
        """Hold a write request for a person. Returns the request, or None when the queue is full."""
        with self._req_lock:
            self._expire_old()
            if sum(1 for r in self.requests.values() if r["status"] == "pending") >= MAX_PENDING:
                return None
            preview = None
            preview_action = tool.actions[action].get("approval_preview")
            if preview_action in tool.actions and tool.actions[preview_action]["effect"] == "read":
                allowed = set(tool.actions[preview_action]["input_schema"].get("properties", {}))
                status, ctype, payload = tool.run(preview_action, {k: v for k, v in args.items() if k in allowed})
                if status == 200 and ctype.startswith("application/json"):
                    preview = json.loads(payload)
            warnings = []
            recent = self.last_risky
            if recent and time.time() - recent["at"] <= RISKY_WINDOW_SECONDS:
                warnings.append({"kind": "after-risky-output", "risk": recent["risk"], "after": recent["what"],
                                 "seconds_ago": int(time.time() - recent["at"]),
                                 "message": f"This request came {int(time.time() - recent['at'])} seconds after {recent['what']} returned text "
                                            f"that looked like it was trying to instruct an AI (risk {recent['risk']}). The agent may have been tricked. "
                                            "Check the input below is something you asked for."})
            input_risk = policy.injection_risk(self.scanner, json.dumps(args).encode())
            if input_risk in ("medium", "high"):
                warnings.append({"kind": "risky-input", "risk": input_risk,
                                 "message": f"The request's own input contains text aimed at an AI (risk {input_risk}). Treat it as suspect."})
            req = {
                "id": "REQ-" + secrets.token_hex(4), "tool": tool.id, "tool_name": tool.manifest["name"],
                "action": action, "description": tool.actions[action]["description"], "input": args,
                "preview": preview, "warnings": warnings, "status": "pending", "created_at": time.time(),
                "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "bytes_in": size, "result": None,
            }
            self.requests[req["id"]] = req
            for old in [k for k, r in self.requests.items() if r["status"] != "pending"][:-200]:
                del self.requests[old]  # keep memory bounded
            return req

    def pending(self) -> list[dict]:
        with self._req_lock:
            self._expire_old()
            return [{k: v for k, v in r.items() if k not in ("result", "created_at")}
                    for r in self.requests.values() if r["status"] == "pending"]

    def decide(self, req_id: str, approve: bool) -> tuple[int, dict]:
        with self._req_lock:
            self._expire_old()
            req = self.requests.get(req_id)
            if req is None:
                return 404, {"error": "No such request."}
            if req["status"] != "pending":
                return 409, {"error": f"This request is already {req['status']}."}
            req["status"] = "running" if approve else "rejected"
        tool = self.by_id[req["tool"]]
        if not approve:
            self.audit.record(actor="agent", tool=tool.id, action=req["action"], effect="write", decision="rejected",
                              status=403, ms=0, bytes_in=req["bytes_in"], note=f"{req['id']} rejected by a person")
            return 200, {"status": "rejected"}
        start = time.perf_counter()
        status, ctype, payload = tool.run(req["action"], {**req["input"], "actor": APPROVED_ACTOR})
        ms = (time.perf_counter() - start) * 1000
        try:
            output = json.loads(payload) if ctype.startswith("application/json") else payload.decode("utf-8")
        except ValueError:
            output = payload.decode("utf-8", "replace")
        with self._req_lock:
            req["status"] = "approved" if status == 200 else "failed"
            req["result"] = {"result_status": status, "output": output,
                             "injection_risk": policy.injection_risk(self.scanner, payload) if status == 200 else "none"}
        self.audit.record(actor="agent", tool=tool.id, action=req["action"], effect="write", decision="approved",
                          status=status, ms=ms, bytes_in=req["bytes_in"],
                          note=f"{req['id']} approved by a person" + ("" if status == 200 else f"; the tool refused: {str(output)[:120]}"))
        return 200, {"status": req["status"], "result_status": status, "output": output}

    def outcome(self, req_id: str) -> tuple[int, dict]:
        with self._req_lock:
            self._expire_old()
            req = self.requests.get(req_id)
            if req is None:
                return 404, {"error": "No such request."}
            body = {"request_id": req["id"], "status": req["status"]}
            if req["result"]:
                body.update(output_is_untrusted=True, notice=policy.UNTRUSTED_NOTICE, **req["result"])
            return 200, body


def check_input(schema: dict, value, path: str = "input") -> str | None:
    """A small JSON Schema check (type, required, properties, enum, items, additionalProperties).

    The gateway refuses anything that does not match the tool's declared input, before the tool runs.
    Returns an error message, or None when the value fits.
    """
    kind = schema.get("type")
    types = {"object": dict, "string": str, "boolean": bool, "array": list, "integer": int}
    if kind in types and (not isinstance(value, types[kind]) or (kind != "boolean" and isinstance(value, bool))):
        return f"{path} must be a{'n' if kind[0] in 'aeiou' else ''} {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{path} must be one of {schema['enum']}"
    if kind == "object":
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in value:
                return f"{path}.{key} is required"
        for key, item in value.items():
            if key not in props:
                if schema.get("additionalProperties", True) is False:
                    return f"{path}.{key} is not allowed"
                continue
            err = check_input(props[key], item, f"{path}.{key}")
            if err:
                return err
    if kind == "array" and "items" in schema:
        for i, item in enumerate(value):
            err = check_input(schema["items"], item, f"{path}[{i}]")
            if err:
                return err
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "secops-toolbox"
    sys_version = ""

    def log_message(self, fmt, *args):  # never log request contents
        pass

    @property
    def box(self) -> Toolbox:
        return self.server.toolbox

    @property
    def is_gateway(self) -> bool:
        return self.server.role == "gateway"

    # ---- responses -------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload, extra: dict | None = None):
        self._send(status, json.dumps(payload).encode("utf-8"), JSON_TYPE, extra)

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "").lower() in self.server.allowed_hosts

    def _same_origin(self, required: bool) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return not required
        return origin == f"http://{self.headers.get('Host', '')}"

    def _read_json(self, limit: int):
        """Content type, length and JSON checks. Returns (body, raw length) or (None, 0) after sending an error."""
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            self._json(415, {"error": "Send the request as application/json."})
            return None, 0
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._json(411, {"error": "Content-Length is required."})
            return None, 0
        if length < 0 or length > limit:
            self._json(413, {"error": "Request is too large."})
            return None, 0
        try:
            return json.loads(self.rfile.read(length).decode("utf-8")), length
        except ValueError:
            self._json(400, {"error": "The body is not valid JSON."})
            return None, 0

    # ---- GET -------------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "Unexpected Host header."})
        url = urlsplit(self.path)
        path = url.path
        if self.is_gateway:
            return self._gateway_get(path)
        if path.startswith("/agent/"):
            where = f"port {self.box.gateway_port}" if self.box.gateway_port else "their own port, opened with --agent-gateway"
            return self._json(404, {"error": f"Agents use {where}, not this one."})
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if path.startswith("/fonts/"):
            name = path[len("/fonts/"):]
            if name not in FONT_FILES:  # only files that exist in shared/fonts, so no path tricks
                return self._json(404, {"error": "Not found."})
            return self._send(200, (FONTS_DIR / name).read_bytes(), FONT_TYPES[Path(name).suffix])
        if path in HOME_FILES:
            name = HOME_FILES[path]
            return self._send(200, (UI_DIR / name).read_bytes(), TYPES[Path(name).suffix])
        if path == "/api/tools":
            return self._json(200, self.box.catalogue())
        if path.startswith("/api/health/"):
            tool = self.box.by_id.get(path[len("/api/health/"):])
            if tool is None:
                return self._json(404, {"error": "No such tool."})
            return self._json(200, self.box.health(tool))
        if path == "/api/audit":
            try:
                after = int(parse_qs(url.query).get("after", ["0"])[0])
            except ValueError:
                after = 0
            return self._json(200, {"entries": self.box.audit.since(after)})
        if path == "/api/approvals":
            return self._json(200, {"requests": self.box.pending()})
        if path == "/api/banners":
            return self._json(200, {"banners": self.box.banners()})
        if path.startswith("/tools/"):
            return self._tool_page(path)
        return self._json(404, {"error": "Not found."})

    def _gateway_get(self, path: str):
        if path == "/agent/tools":
            if self._agent_ok():
                self._json(200, {"tools": policy.mcp_tools(self.box.tools)})
            return
        if path.startswith("/agent/requests/"):
            if self._agent_ok():
                status, body = self.box.outcome(path[len("/agent/requests/"):])
                self._json(status, body)
            return
        return self._json(404, {"error": "Not found. This port is the agent gateway only."})

    def _tool_page(self, path: str):
        parts = path.split("/")  # ["", "tools", "<id>", ...]
        tool = self.box.by_id.get(parts[2]) if len(parts) > 2 else None
        if tool is None or not tool.public()["ui"]:
            return self._json(404, {"error": "No such tool page."})
        if len(parts) == 3:  # /tools/<id> -> /tools/<id>/ so the page's relative links work
            return self._send(301, b"", "text/plain", {"Location": f"/tools/{tool.id}/"})
        rest = "/".join(parts[3:])
        if rest == "sample.txt":
            sample = tool.sample()
            if sample is None:
                return self._json(404, {"error": "No sample."})
            return self._send(200, sample.encode("utf-8"), "text/plain; charset=utf-8")
        name = TOOL_FILES.get(rest)
        if name is None:
            return self._json(404, {"error": "Not found."})
        self._send(200, (tool.folder / "ui" / name).read_bytes(), TYPES[Path(name).suffix])

    # ---- POST ------------------------------------------------------------
    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "Unexpected Host header."})
        path = urlsplit(self.path).path
        if self.is_gateway:
            if path == "/agent/call":
                return self._agent_call()
            return self._json(404, {"error": "Not found. This port is the agent gateway only."})
        if path.startswith("/api/approvals/"):
            return self._approval(path[len("/api/approvals/"):])
        if path == "/api/gateway/close":
            if not self._same_origin(required=True):
                return self._json(403, {"error": "The kill switch can only be used from the toolbox pages."})
            status, result = self.box.kill_gateway()
            return self._json(status, result)
        parts = path.split("/")  # ["", "tools", "<id>", "api", "<action>"]
        if len(parts) != 5 or parts[1] != "tools" or parts[3] != "api":
            return self._json(404, {"error": "Not found."})
        tool = self.box.by_id.get(parts[2])
        action = parts[4]
        if tool is None or not tool.runnable or action not in tool.actions:
            return self._json(404, {"error": "Not found."})
        # Browser pages always send Origin on POST. Requiring it keeps this door for people in a browser.
        if not self._same_origin(required=True):
            return self._json(403, {"error": "Cross-site or non-browser requests are not allowed here."})
        body, size = self._read_json(tool.max_body)
        if body is None and size == 0:
            return
        if isinstance(body, dict):
            body.pop("actor", None)  # only the approval step may say an agent did this
        start = time.perf_counter()
        status, content_type, payload = tool.run(action, body)
        self.box.audit.record(actor="person", tool=tool.id, action=action, effect=tool.actions[action]["effect"],
                              decision="allowed", status=status, ms=(time.perf_counter() - start) * 1000,
                              bytes_in=size)
        self._send(status, payload, content_type)

    def _approval(self, req_id: str):
        if not self._same_origin(required=True):
            return self._json(403, {"error": "Approvals can only be given from the toolbox page."})
        body, size = self._read_json(4096)
        if body is None and size == 0:
            return
        if not isinstance(body, dict) or body.get("decision") not in ("approve", "reject"):
            return self._json(400, {"error": 'Send {"decision": "approve"} or {"decision": "reject"}.'})
        status, result = self.box.decide(req_id, body["decision"] == "approve")
        self._json(status, result)

    def _agent_ok(self) -> bool:
        """Gateway open, no browser origin, correct token. Sends the error itself when not."""
        if not self.box.gateway_open:
            self._json(403, {"error": "The agent gateway is closed."})
            return False
        if self.headers.get("Origin") is not None:
            self._json(403, {"error": "Web pages cannot use the agent gateway."})
            return False
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not hmac.compare_digest(token.encode(), self.box.agent_token.encode()):
            # A wrong token is worth knowing about: something on this computer is probing the gateway.
            self.box.audit.record(actor="unknown", tool="gateway", action=urlsplit(self.path).path[:60],
                                  effect="?", decision=policy.BLOCK, status=401, ms=0, bytes_in=0,
                                  note="Missing or wrong agent token")
            self._json(401, {"error": "Missing or wrong agent token."}, {"WWW-Authenticate": "Bearer"})
            return False
        return True

    def _agent_call(self):
        if not self._agent_ok():
            return
        if not self.box.allow_agent_call():
            return self._json(429, {"error": f"More than {AGENT_CALLS_PER_MINUTE} calls a minute. Slow down."},
                              {"Retry-After": "60"})
        body, size = self._read_json(self.box.max_body)
        if body is None and size == 0:
            return
        if not isinstance(body, dict) or not isinstance(body.get("tool"), str):
            return self._json(400, {"error": 'Send {"tool": "<name from /agent/tools>", "input": {...}}.'})
        tool, action = policy.find_by_mcp_name(self.box.tools, body["tool"])
        if tool is None:
            self.box.audit.record(actor="agent", tool="?", action=body["tool"][:60], effect="?", decision=policy.BLOCK,
                                  status=404, ms=0, bytes_in=size, note="Unknown tool name")
            return self._json(404, {"error": "No such tool. Use a name from /agent/tools."})
        spec = tool.actions[action]
        decision, reason = policy.decide(tool, action)

        def log(status, note="", ms=0.0, risk=""):
            self.box.audit.record(actor="agent", tool=tool.id, action=action, effect=spec["effect"],
                                  decision=decision, status=status, ms=ms, bytes_in=size, note=note, risk=risk)

        if decision not in (policy.ALLOW, policy.APPROVAL):
            log(403, reason)
            return self._json(403, {"decision": decision, "reason": reason})
        args = body.get("input", {})
        problem = check_input(spec["input_schema"], args)
        if problem:
            decision = "refused"
            log(400, f"Input refused: {problem}")
            return self._json(400, {"decision": "refused", "reason": f"Input does not match the tool's schema: {problem}"})

        if decision == policy.APPROVAL:
            req = self.box.queue(tool, action, args, size)
            if req is None:
                log(429, "Approval queue is full")
                return self._json(429, {"decision": decision, "reason": "Too many requests are already waiting for a person."})
            flag = "; after risky output" if any(w["kind"] == "after-risky-output" for w in req["warnings"]) else ""
            log(202, f"Waiting for a person: {req['id']}{flag}")
            return self._json(202, {"decision": decision, "reason": reason, "request_id": req["id"],
                                    "status_url": f"/agent/requests/{req['id']}",
                                    "expires_in_minutes": APPROVAL_TTL_SECONDS // 60})

        start = time.perf_counter()
        status, content_type, payload = tool.run(action, args)
        ms = (time.perf_counter() - start) * 1000
        risk = policy.injection_risk(self.box.scanner, payload) if status == 200 else "none"
        note = f"Output injection risk: {risk}" if risk not in ("none", "unknown") else ""
        log(status, note, ms, risk if risk != "unknown" else "")
        if risk in ("medium", "high"):
            self.box.last_risky = {"at": time.time(), "risk": risk, "what": f"{tool.manifest['name']} ({action})"}
        try:
            output = json.loads(payload.decode("utf-8")) if content_type.startswith("application/json") else payload.decode("utf-8")
        except ValueError:
            output = payload.decode("utf-8", "replace")
        self._json(status, {
            "decision": decision,
            "status": status,
            "output_is_untrusted": True,
            "notice": policy.UNTRUSTED_NOTICE,
            "injection_risk": risk,
            "output": output,
        })


def _server(port: int, role: str, box: Toolbox) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    actual = server.server_address[1]
    server.allowed_hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    server.role = role
    server.toolbox = box
    return server


def make_server(port: int = 8700, agent_gateway: bool = False, root: Path | None = None) -> ThreadingHTTPServer:
    """The people's door. When agent_gateway is true, server.gateway holds the agents' door (not started)."""
    box = Toolbox(agent_gateway=agent_gateway, root=root)
    server = _server(port, "ui", box)
    server.gateway = None
    return server


def make_gateway(box: Toolbox, port: int = 8701) -> ThreadingHTTPServer:
    """The agents' door, sharing the same toolbox (tools, rules, audit log, approval queue)."""
    gateway = _server(port, "gateway", box)
    box.gateway_port = gateway.server_address[1]
    return gateway
