#!/usr/bin/env python3
"""Run every check in the repo: each tool's tests, then the AI red-team score gate.

Used by GitHub Actions on every push and pull request, and handy locally:
    python scripts/check.py

Each suite runs in its own process from its own folder, the way the tools are run. Exits non-zero
if any suite fails or the red-team scores drop. When GITHUB_STEP_SUMMARY is set (on GitHub), it
writes a results table there so the run's page shows what passed.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def suites():
    for tests in sorted(REPO.glob("*/tests")):
        folder = tests.parent
        if folder.name == "toolbox":
            yield folder.name, REPO, ["-m", "unittest", "toolbox.tests.test_toolbox", "toolbox.tests.test_mcp", "toolbox.tests.test_honest_labels"]
        else:
            yield folder.name, folder, ["-m", "unittest", "discover", "-s", "tests"]


def main() -> int:
    rows, failed, total = [], 0, 0
    for name, cwd, args in suites():
        start = time.time()
        p = subprocess.run([sys.executable, *args], cwd=cwd, capture_output=True, text=True, timeout=900)
        out = p.stdout + p.stderr
        ran = int(m.group(1)) if (m := re.search(r"^Ran (\d+) test", out, re.MULTILINE)) else 0
        ok = p.returncode == 0
        total += ran
        failed += not ok
        rows.append((name, ran, ok, round(time.time() - start, 1)))
        print(f"{'PASS' if ok else 'FAIL'}  {name:34} {ran:4} tests  {rows[-1][3]}s", flush=True)
        if not ok:
            print(out[-4000:])

    gate = subprocess.run([sys.executable, "redteam.py", "--check"], cwd=REPO / "ai-redteam-python", capture_output=True, text=True, timeout=600)
    print(gate.stdout + gate.stderr)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"## Checks on Python {sys.version.split()[0]}\n\n")
            fh.write(f"**{total} tests in {len(rows)} suites: {'all passed' if not failed else f'{failed} suite(s) failed'}.**\n\n")
            fh.write("| Suite | Tests | Result |\n| --- | ---: | --- |\n")
            for name, ran, ok, _ in rows:
                fh.write(f"| {name} | {ran} | {'pass' if ok else '**FAIL**'} |\n")
            fh.write("\n" + gate.stdout.split("<<SUMMARY>>")[-1] if "<<SUMMARY>>" in gate.stdout else "")
    print(f"\n{total} tests in {len(rows)} suites, {failed} failed. Red-team gate: {'passed' if gate.returncode == 0 else 'FAILED'}.")
    return 1 if failed or gate.returncode else 0


if __name__ == "__main__":
    raise SystemExit(main())
