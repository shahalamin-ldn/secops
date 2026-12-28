"""Find the tools in this repo and load them.

Every tool folder has a `tool.json` "ID card": what the tool does, which stage of the
analyst's workflow it belongs to, and what each of its actions does (read, write, or
handle secrets). The toolbox builds the homepage and the agent rules from these cards,
so adding a tool means adding a folder with a card, nothing else.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLBOX_DIR = Path(__file__).resolve().parent

# The stages an alert moves through, plus hardening before and lab testing after.
STAGES = [
    {"id": "harden", "name": "Harden", "blurb": "Make systems harder to break into"},
    {"id": "cloud", "name": "Cloud", "blurb": "Find the open doors in cloud setups before attackers' scanners do"},
    {"id": "email", "name": "Email", "blurb": "Catch the scams, lures and hidden tricks that arrive in the inbox"},
    {"id": "detect", "name": "Detect", "blurb": "Notice that something is wrong"},
    {"id": "triage", "name": "Triage", "blurb": "Decide what matters and what is noise"},
    {"id": "investigate", "name": "Investigate", "blurb": "Work out what happened"},
    {"id": "report", "name": "Report", "blurb": "Hand over, measure, improve"},
    {"id": "test", "name": "Test in the lab", "blurb": "Attack your own lab to check the defences"},
    {"id": "secure-ai", "name": "Secure the AI", "blurb": "Attack and defend the AI agents themselves"},
]
STAGE_IDS = {s["id"] for s in STAGES}
EFFECTS = {"read", "write", "secret"}
RUNTIMES = {"python", "powershell"}

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_]{1,30}$")
_FILE = re.compile(r"^[A-Za-z0-9_.-]{1,60}$")
_load_lock = threading.Lock()


class ManifestError(ValueError):
    pass


def _check_manifest(m: dict, folder: Path) -> None:
    def need(cond, msg):
        if not cond:
            raise ManifestError(msg)

    need(isinstance(m, dict), "tool.json must be a JSON object")
    need(isinstance(m.get("id"), str) and _ID.match(m["id"]), "id must be lowercase letters, digits and hyphens")
    for key in ("name", "summary"):
        need(isinstance(m.get(key), str) and 0 < len(m[key]) <= 300, f"{key} must be a short string")
    need(m.get("stage") in STAGE_IDS, f"stage must be one of {sorted(STAGE_IDS)}")
    need(m.get("runtime") in RUNTIMES, f"runtime must be one of {sorted(RUNTIMES)}")
    need(isinstance(m.get("ui", False), bool), "ui must be true or false")
    if "project" in m:
        need(isinstance(m["project"], int) and 1 <= m["project"] <= 99, "project must be a number from 1 to 99")
    if "readme" in m:
        need(isinstance(m["readme"], str) and _FILE.match(m["readme"]), "readme must be a file name in the folder")
    actions = m.get("actions")
    need(isinstance(actions, list) and actions, "actions must be a non-empty list")
    seen = set()
    for a in actions:
        need(isinstance(a, dict) and isinstance(a.get("name"), str) and _ACTION.match(a["name"]), "bad action name")
        need(a["name"] not in seen, f"duplicate action {a['name']}")
        seen.add(a["name"])
        need(a.get("effect") in EFFECTS, f"action {a['name']}: effect must be read, write or secret")
        need(isinstance(a.get("description"), str) and a["description"], f"action {a['name']}: needs a description")
        if m["runtime"] == "python":
            need(isinstance(a.get("input_schema"), dict), f"action {a['name']}: needs an input_schema")
            if "probe" in a:
                need(isinstance(a["probe"], dict), f"action {a['name']}: probe must be an object")
    if "banner" in m:
        need(m["banner"] in seen, "banner must name one of the tool's actions")
        need(next(a for a in actions if a["name"] == m["banner"])["effect"] == "read", "the banner action must be read-only")
    if m["runtime"] == "python":
        need(isinstance(m.get("entry"), str) and _FILE.match(m["entry"]) and m["entry"].endswith(".py"),
             "entry must be a .py file name in the tool folder")
        need((folder / m["entry"]).is_file(), f"entry file {m['entry']} not found")
        if m.get("ui"):
            need((folder / "ui" / "index.html").is_file(), "ui is true but ui/index.html is missing")
    else:
        need(isinstance(m.get("run"), list) and all(isinstance(r, str) for r in m["run"]), "run must be a list of commands")


def _load_module(folder: Path, entry: str, alias: str):
    """Import a tool's entry file without its module names leaking into, or clashing with, other tools.

    Two tools can both have a `samples.py` or `webui.py`. Each tool is imported with its own
    folder first on the path, then its modules are taken back out of the shared module cache.
    """
    local = {p.stem for p in folder.glob("*.py")}
    with _load_lock:
        saved = {n: sys.modules.pop(n) for n in list(sys.modules) if n.split(".")[0] in local}
        sys.path.insert(0, str(folder))
        try:
            spec = importlib.util.spec_from_file_location(alias, folder / entry)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        finally:
            sys.path.remove(str(folder))
            for n in list(sys.modules):
                if n.split(".")[0] in local:
                    sys.modules.pop(n, None)
            sys.modules.update(saved)
    return module


def _count_tests(folder: Path) -> int:
    total = 0
    for f in (folder / "tests").glob("test_*.py"):
        total += len(re.findall(r"^\s*def test_", f.read_text(encoding="utf-8"), re.M))
    return total


class Tool:
    def __init__(self, folder: Path, manifest: dict):
        self.folder = folder
        self.manifest = manifest
        self.id = manifest["id"]
        self.module = None
        self.actions = {a["name"]: a for a in manifest["actions"]}
        self.tests = _count_tests(folder)

    @property
    def runnable(self) -> bool:
        return self.module is not None

    @property
    def max_body(self) -> int:
        return int(getattr(self.module, "MAX_BODY", 1_000_000))

    def run(self, action: str, body) -> tuple[int, str, bytes]:
        return self.module.run_action(action, body)

    def sample(self) -> str | None:
        fn = getattr(self.module, "demo_text", None)
        return fn() if callable(fn) else None

    def public(self) -> dict:
        m = self.manifest
        return {
            "id": self.id, "name": m["name"], "summary": m["summary"], "stage": m["stage"],
            "project": m.get("project"), "runtime": m["runtime"], "folder": self.folder.name,
            "ui": bool(m.get("ui")) and self.runnable, "tests": self.tests, "run": m.get("run", []),
            "actions": [{"name": a["name"], "description": a["description"], "effect": a["effect"]}
                        for a in m["actions"]],
        }


def load_tools(root: Path = ROOT) -> tuple[list[Tool], list[dict]]:
    """Return (tools, problems). A broken tool is reported, never allowed to stop the toolbox."""
    tools, problems, ids = [], [], set()
    for card in sorted(root.glob("*/tool.json")):
        folder = card.parent
        try:
            manifest = json.loads(card.read_text(encoding="utf-8"))
            _check_manifest(manifest, folder)
            if manifest["id"] in ids:
                raise ManifestError(f"id {manifest['id']} is used twice")
            tool = Tool(folder, manifest)
            if manifest["runtime"] == "python":
                module = _load_module(folder, manifest["entry"], f"secops_tool_{manifest['id'].replace('-', '_')}")
                if not callable(getattr(module, "run_action", None)) or not isinstance(getattr(module, "ACTIONS", None), dict):
                    raise ManifestError(f"{manifest['entry']} must define run_action() and ACTIONS")
                missing = set(tool.actions) - set(module.ACTIONS)
                if missing:
                    raise ManifestError(f"tool.json lists actions the code does not have: {sorted(missing)}")
                tool.module = module
            ids.add(manifest["id"])
            tools.append(tool)
        except Exception as exc:  # report it and carry on with the other tools
            problems.append({"folder": folder.name, "error": str(exc)[:300]})
    order = {s["id"]: i for i, s in enumerate(STAGES)}
    tools.sort(key=lambda t: (order[t.manifest["stage"]], t.manifest["name"]))
    return tools, problems


def load_roadmap(tools: list[Tool]) -> list[dict]:
    data = json.loads((TOOLBOX_DIR / "roadmap.json").read_text(encoding="utf-8"))
    built = {t.manifest.get("project") for t in tools}
    return [p for p in data["planned"] if p["project"] not in built and p["stage"] in STAGE_IDS]
