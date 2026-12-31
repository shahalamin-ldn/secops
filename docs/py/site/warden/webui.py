"""The browser bridge (site/pyshim.js) calls run_action. This page has no local server."""
from __future__ import annotations

import json

import arena


def run_action(action: str, body) -> tuple[int, str, bytes]:
    kind = "application/json"
    if action not in arena.API or not isinstance(body, dict):
        return 400, kind, json.dumps({"error": "That request isn't one this page understands."}).encode()
    try:
        return 200, kind, json.dumps(arena.API[action](body), ensure_ascii=False).encode()
    except ValueError as exc:
        return 400, kind, json.dumps({"error": str(exc)}).encode()
