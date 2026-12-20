"""A record of every tool call: who asked, which tool, what the rules decided.

It never stores what was analysed (the text, the results), only facts about the call,
because incident text often contains things that should not sit in a log.
Kept in memory only, and cleared when the toolbox stops.
"""
from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timezone


class AuditLog:
    def __init__(self, size: int = 500):
        self._entries: deque[dict] = deque(maxlen=size)
        self._seq = 0
        self._lock = threading.Lock()

    def record(self, *, actor: str, tool: str, action: str, effect: str, decision: str,
               status: int, ms: float, bytes_in: int, note: str = "", risk: str = "") -> dict:
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "actor": actor, "tool": tool, "action": action, "effect": effect,
                "decision": decision, "status": status, "ms": round(ms, 1), "bytes_in": bytes_in,
                "note": note[:200],
            }
            if risk:  # the prompt-injection risk of what a read returned (none/low/medium/high)
                entry["risk"] = risk
            self._entries.append(entry)
            return entry

    def since(self, seq: int) -> list[dict]:
        with self._lock:
            return [e for e in self._entries if e["seq"] > seq]
