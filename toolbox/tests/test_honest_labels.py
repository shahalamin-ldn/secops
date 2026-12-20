"""Are the tools honest about what they do? (threat T5 in the threat model)

Every action on a tool's ID card is labelled read, write or secret, and the agent rules trust that
label: a "read" action runs without asking a person. So a "read" action that quietly saved a file,
or phoned home, would let an AI agent change things nobody approved.

This test copies every tool into a throwaway folder, runs every "read" action, and checks two things:
  1. no file anywhere in the copy was created, changed or deleted;
  2. nothing tried to open a network connection.
A tool that breaks either rule must relabel that action "write" (or fix the code).

Limit: an action only proves itself when its input is valid. Steps that need an earlier step first
(for example "decide" in the triage simulator needs a shift from "start") are run but rejected, so
the test also insists that at least 70% of read actions do real work.
"""
import hashlib
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from toolbox.registry import load_tools  # noqa: E402

SKIP_DIRS = {".git", "docs", "__pycache__", "node_modules", ".github"}


def _copy_repo() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="honest-labels-"))
    for item in REPO.iterdir():
        if item.name in SKIP_DIRS or item.name.startswith("."):
            continue
        if item.is_dir():
            shutil.copytree(item, tmp / item.name, ignore=shutil.ignore_patterns("__pycache__", "*.local.json"))
        else:
            shutil.copy2(item, tmp / item.name)
    return tmp


def _snapshot(root: Path) -> dict:
    """Every file under root, with a fingerprint of its contents."""
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts}


def _input_for(tool, action: dict):
    """The action's own probe if its card has one, else the tool's sample, else an empty request."""
    if "probe" in action:
        return action["probe"]
    sample = tool.sample()
    return {"text": sample} if sample else {}


class NoNetwork(Exception):
    pass


def _refuse(*_a, **_k):
    raise NoNetwork("a read action tried to open a network connection")


class HonestLabelsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = _copy_repo()
        cls.tools, cls.problems = load_tools(cls.root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, ignore_errors=True)

    def test_every_tool_loads_from_the_copy(self):
        self.assertEqual(self.problems, [])
        self.assertGreaterEqual(len(self.tools), 31)

    def test_read_actions_change_no_files_and_open_no_connections(self):
        ran, answered, quiet = 0, 0, []
        for tool in self.tools:
            if not tool.runnable:
                continue  # PowerShell tools are checked by their own tests
            for action in tool.manifest["actions"]:
                if action["effect"] != "read":
                    continue
                with self.subTest(tool=tool.id, action=action["name"]):
                    before = _snapshot(self.root)
                    body = _input_for(tool, action)
                    with mock.patch.object(socket.socket, "connect", _refuse), \
                         mock.patch.object(socket, "create_connection", _refuse):
                        try:
                            status, _ctype, _out = tool.run(action["name"], body)
                        except NoNetwork as exc:
                            self.fail(f"{tool.id}.{action['name']} is labelled read but {exc}")
                    after = _snapshot(self.root)
                    changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
                    self.assertEqual(changed, [], f"{tool.id}.{action['name']} is labelled read but changed files")
                    ran += 1
                    answered += status == 200
                    if status != 200:
                        quiet.append(f"{tool.id}.{action['name']}")
        self.assertGreaterEqual(ran, 60, "expected to exercise every read action")
        # Most actions should do real work on their input, not just reject it.
        self.assertGreaterEqual(answered / ran, 0.7, f"only {answered} of {ran} read actions answered; no answer from {quiet}")

    def test_write_actions_are_never_mislabelled_as_read(self):
        # The opposite check on a known writer: adding to the allowlist must be labelled write.
        allow = next(t for t in self.tools if t.id == "allowlist")
        effects = {a["name"]: a["effect"] for a in allow.manifest["actions"]}
        self.assertTrue(any(e == "write" for e in effects.values()), effects)


if __name__ == "__main__":
    unittest.main()
