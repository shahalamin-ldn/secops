#!/usr/bin/env python3
"""Build the showcase website into docs/ (served by GitHub Pages).

  python site/build.py

It copies every Python tool's own web page into docs/tools/<id>/, adds the Pyodide bridge
(site/pyshim.js) so the page's API calls are answered by the tool's real Python code
running in the visitor's browser, and copies just the Python files each tool needs into
docs/py/. The landing page lists every tool. docs/pyodide/ (vendored Pyodide) is kept.
"""
from __future__ import annotations

import json
import re
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "site"
OUT = REPO / "docs"
GITHUB = "https://github.com/shahalamin-ldn/secops"
EMAIL = "shahalamin.sa@gmail.com"
sys.path.insert(0, str(REPO))
from toolbox import registry
sys.path.insert(0, str(REPO / "site"))
import study  # noqa: E402

LINKEDIN = "https://www.linkedin.com/in/shahalamin0904/"  # add the profile address here to show the LinkedIn button
RED_STAGES = {"test"}  # pages that attack something are drawn in red
RED_TOOLS = {"ai-redteam"}
QUIET_STAGES = {"report"}  # reports measure the team; they have no threats to raise a siren for
BLOCK = {"privilege-discovery": "discover", "recon-lab": "discover", "ai-redteam": "guardrails", "agent-monitor": "live"}  # parts that need a real machine or network
# The sections come from the toolbox registry, so the site and the toolbox can't disagree.
PLAIN = {  # the tracker's plain-English line for each project
    33: "A bouncer for your AI assistant: however convincing the note hidden in an email is, it still can't walk the payroll file out of the building.",
    31: "A security camera for your AI assistant: learns how it normally works and raises the alarm when it starts acting like someone else is pulling the strings.",
    32: "Slips a few poisoned examples into what a spam filter learns from, so it secretly lets through any phishing email with a magic phrase, then audits the data and finds the phrase.",
    34: "Counts wrong passwords per person per hour and raises the alarm at five, then catches the attacks that rule misses: guessed passwords, one address trying every account, impossible travel and attackers pacing themselves to stay under the limit.",
    35: "Reads the plans of an Azure setup and points at the open doors: remote desktop open to the whole internet, public file storage, databases anyone can reach and admins without a second login step.",
    36: "Sniffs through code, config files, logs and old commits for passwords and keys that should never be there, hides most of each one, and says what to switch off first.",
    37: "X-rays a suspicious email: who really sent it, where its links go, what its attachments are and what it wants you to do. It ignores spelling, because AI writes perfect phishing now.",
    38: "Checks your AI assistant's summary against the email you can actually see, and catches claims an attacker planted in text only the AI reads.",
    39: "An exam for email detectors: every attack sits next to an honest email that looks just like it. You can take it too.",
    40: "An MOT for AI assistants: it decides what to check, runs the other tools here, and hands you a pass or fail sheet with the fixes in order.",
    41: "Writes a one-page security policy for your company, in plain words with a reason for every rule, and spots what's vague or out of date in an old one.",
    30: "Reads the label on an AI plug-in before you install it, and warns you if the label is secretly giving the AI orders.",
    29: "A practice burglar for AI: 50 sneaky notes that try to trick an AI analyst, and a scorecard of which ones the alarms caught.",
    19: "A highlighter that finds the bad addresses and fingerprints in a wall of text, and warns you if the text is trying to boss an AI around.",
    26: "Describe what a burglar did; it tells you the official crime code for each move.",
    25: "The building's guest list: who's allowed in, who vouched for them, and when their pass runs out.",
    24: "A kitchen timer for every alert. It goes red before the deadline, with a movie-style alarm for emergencies.",
    23: "The note the night nurse leaves the morning nurse: what's open, what's done, what to watch.",
    28: "The team's report card: how many alerts, how fast we answered, and whether attackers are faster than us.",
    18: "Turns down the false alarms without taping over the smoke alarm.",
    22: "A flight simulator for analysts: practise closing, escalating or containing fake alerts against the clock.",
    27: "A triage nurse for alerts: how urgent, who to call, and what not to do.",
    15: "Reads the door log and tells each flat's story: who tried the door, who got in, what they took.",
    16: "An insurance quote for every account: how likely it is to be broken into, times how bad that would be.",
    17: "Spot the difference between two photos of a folder: what appeared, what changed, what vanished.",
    20: "The detective's pinboard with red string: links clues that share a person, address or time into one story.",
    21: "Writes the 'why this was a false alarm' note for the ticket, with the proof, so nobody has to guess later.",
    1: "Learns everyone's usual routine, then taps you on the shoulder when someone logs in at 3am from somewhere new.",
    7: "Flags commands that are suspiciously long, like a note with far too much small print.",
    3: "Spots the program only one computer in the company has ever run: the odd one out.",
    5: "Flags programs running from the junk drawer (Downloads, Temp) instead of the proper cupboard.",
    4: "Notices when a background service keeps falling over and getting back up more than normal.",
    6: "A list of places our computers phoned today that they've never phoned before.",
    2: "A family tree of programs that highlights odd couples, like Word giving birth to PowerShell.",
    10: "Lists what keys your own account holds on your own computer. It looks, never touches.",
    11: "A guard walking round your own building checking which doors are open. Your lab only.",
    13: "Draw the burglar's route step by step, with the official name for each move.",
    9: "A guide to everyday Windows tools that burglars borrow, and how to catch them doing it.",
    12: "Makes clearly labelled fake-scam scenarios to train staff to spot the real thing.",
    14: "Shows how attackers disguise commands, and how a detector takes the disguise off.",
    8: "A practice burglar trying common passwords on a fake front door in your lab, to test the alarms.",
}
DEP = re.compile(r'"([a-z0-9-]+-python|shared)"')


def deps(folder: str, seen: set[str]) -> set[str]:
    """Folders a tool reads code or data from (found by name in its Python files), recursively."""
    if folder in seen:
        return seen
    seen.add(folder)
    for py in (REPO / folder).rglob("*.py"):
        if "tests" in py.parts:
            continue
        for m in DEP.finditer(py.read_text(encoding="utf-8")):
            dep = m.group(1)
            if (REPO / dep).is_dir():
                deps(dep, seen)
    return seen


def runtime_files(folder: str) -> list[str]:
    out = []
    for p in sorted((REPO / folder).rglob("*")):
        rel = p.relative_to(REPO)
        if not p.is_file() or any(part in ("tests", "ui", "docs", "__pycache__", "fonts") for part in rel.parts):
            continue
        if p.suffix in (".py", ".json") and not p.name.endswith(".local.json"):
            out.append(rel.as_posix())
    return out


def build() -> None:
    for child in OUT.iterdir() if OUT.exists() else []:
        if child.name != "pyodide":
            shutil.rmtree(child) if child.is_dir() else child.unlink()
    OUT.mkdir(exist_ok=True)
    shutil.copytree(REPO / "shared" / "fonts", OUT / "fonts")
    (OUT / "assets").mkdir()
    for name in ("pyshim.js", "site.css", "site.js", "warden.css", "terminal.css", "warden-life.js", "siren.js", "study.js"):
        shutil.copy(SITE / name, OUT / "assets" / name)
    shutil.copy(REPO / "toolbox" / "ui" / "warden.js", OUT / "assets" / "warden.js")
    copied, tools = set(), []
    for card_path in sorted(REPO.glob("*/tool.json")):
        card = json.loads(card_path.read_text(encoding="utf-8"))
        folder = card_path.parent.name
        entry = {"id": card["id"], "name": card["name"], "project": card.get("project"), "stage": card["stage"], "summary": card["summary"],
                 "plain": PLAIN.get(card.get("project"), ""), "code": f"{GITHUB}/tree/main/{folder}", "live": False, "shot": "", "red": card["stage"] in RED_STAGES or card["id"] in RED_TOOLS}
        ui = card_path.parent / "ui"
        if card.get("runtime") == "python" and ui.is_dir() and (card_path.parent / "webui.py").exists():
            dest = OUT / "tools" / card["id"]
            shutil.copytree(ui, dest)
            files = sorted({f for d in deps(folder, set()) for f in runtime_files(d)})
            for f in files:
                if f not in copied:
                    (OUT / "py" / f).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(REPO / f, OUT / "py" / f)
                    copied.add(f)
            (dest / "files.json").write_text(json.dumps(files), encoding="utf-8")
            if '"/sample.txt"' in (card_path.parent / "webui.py").read_text(encoding="utf-8"):
                # the local server makes its sample on request; the static site needs it as a file
                out = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, '.'); import webui; sys.stdout.write(webui.demo_text())"],
                                     cwd=card_path.parent, capture_output=True, text=True, check=True).stdout
                (dest / "sample.txt").write_text(out, encoding="utf-8")
            html = (dest / "index.html").read_text(encoding="utf-8")
            html = html.replace('href="/fonts/fonts.css"', 'href="../../fonts/fonts.css"')
            html = html.replace('class="toolbox-link" href="../../" hidden>Back to the toolbox', 'class="toolbox-link" href="../../">Back to all the tools')
            bridge = (f'<script src="../../pyodide/pyodide.js"></script>\n  <script src="../../assets/pyshim.js" data-tool="{folder}" '
                      f'data-block="{BLOCK.get(card["id"], "")}"></script>\n  ')
            html = html.replace('<script src="theme.js"></script>', bridge + '<script src="theme.js"></script>', 1)
            # Terminal theme, the corner Warden and the threat siren. Website only: the local tool pages are untouched.
            html = html.replace('<link rel="stylesheet" href="style.css">', '<link rel="stylesheet" href="style.css">\n  <link rel="stylesheet" href="../../assets/warden.css">\n'
                                '  <link rel="stylesheet" href="../../assets/terminal.css">\n  <script src="../../assets/warden.js" defer></script>\n'
                                '  <script src="../../assets/warden-life.js" defer></script>\n  <script src="../../assets/siren.js" defer></script>', 1)
            # Version each page's own script and styles, so a browser never mixes an old app.js with a new page.
            for asset in ("app.js", "style.css", "kit.js"):
                src = card_path.parent / "ui" / asset
                if src.exists():
                    tag = hashlib.sha256(src.read_bytes()).hexdigest()[:10]
                    html = html.replace(f'="{asset}"', f'="{asset}?v={tag}"')
            # Study guide: a button in the header opens the tool's STUDY.md in a side panel.
            guide = card_path.parent / "STUDY.md"
            if guide.exists():
                html = html.replace('Back to all the tools</a>', 'Back to all the tools</a>\n    <button type="button" class="study-btn" id="study-open" '
                                    'aria-haspopup="dialog" aria-expanded="false">Study guide</button>', 1)
                html = html.replace('</body>', '<template id="study-src">\n' + study.render(guide.read_text(encoding="utf-8"))
                                    + '\n</template>\n<script src="../../assets/study.js" defer></script>\n</body>', 1)
            if card["stage"] in QUIET_STAGES:
                html = html.replace('<html lang="en"', '<html lang="en" data-siren="off"', 1)
            if card["stage"] in RED_STAGES or card["id"] in RED_TOOLS:
                html = html.replace('<html lang="en">', '<html lang="en" class="red">', 1)
            (dest / "index.html").write_text(html, encoding="utf-8")
            entry["live"] = True
        shot = card_path.parent / "docs" / "screenshot.png"
        if shot.exists():
            (OUT / "shots").mkdir(exist_ok=True)
            shutil.copy(shot, OUT / "shots" / f"{card['id']}.png")
            entry["shot"] = f"shots/{card['id']}.png"
        tools.append(entry)
    order = {s["id"]: i for i, s in enumerate(registry.STAGES)}
    tools.sort(key=lambda t: (order.get(t["stage"], 99), t["name"]))
    data = {"stages": [dict(s) for s in registry.STAGES], "tools": tools, "github": GITHUB, "email": EMAIL, "linkedin": LINKEDIN,
            "tests": count_tests(), "built": sum(1 for t in tools if t["project"])}
    (OUT / "assets" / "tools.json").write_text(json.dumps(data, indent=1), encoding="utf-8")
    shutil.copy(SITE / "index.html", OUT / "index.html")
    shutil.copytree(SITE / "agent", OUT / "agent")  # analyst agent replay
    # The threat model and the system card are built from the repo's own docs, so page and doc always agree.
    sys.path.insert(0, str(SITE))
    import mdlite
    shutil.copytree(SITE / "threat-model", OUT / "threat-model")
    tm = mdlite.threats((REPO / "toolbox" / "docs" / "threat-model.md").read_text(encoding="utf-8"))
    (OUT / "threat-model" / "threats.json").write_text(json.dumps(tm, ensure_ascii=False, indent=1), encoding="utf-8")
    shutil.copytree(SITE / "system-card", OUT / "system-card")
    card = mdlite.to_html((REPO / "toolbox" / "docs" / "system-card.md").read_text(encoding="utf-8"),
                          {"threat-model.md": "../threat-model/"})
    page = OUT / "system-card" / "index.html"
    page.write_text(page.read_text(encoding="utf-8").replace("{{CARD}}", card), encoding="utf-8")
    build_warden(copied)
    (OUT / ".nojekyll").write_text("", encoding="utf-8")  # serve files as they are
    print(f"Built {len(tools)} tool cards ({sum(t['live'] for t in tools)} live) and {len(copied)} Python/data files into docs/.")


def build_warden(copied: set[str]) -> None:
    """Warden's comic: the page, every ready-made fight worked out by the tools, and the Python for visitors' own attacks."""
    src, dest = SITE / "warden", OUT / "warden"
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns("*.py", "__pycache__"))
    card = subprocess.run([sys.executable, "-I", str(src / "arena.py")], cwd=src, capture_output=True, text=True, check=True, encoding="utf-8").stdout
    (dest / "fights.json").write_text(card, encoding="utf-8")
    files = sorted({f for d in deps("site/warden", set()) for f in runtime_files(d)})
    for f in files:
        if f not in copied:
            (OUT / "py" / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / f, OUT / "py" / f)
            copied.add(f)
    (dest / "files.json").write_text(json.dumps(files), encoding="utf-8")
    page = dest / "index.html"
    html = page.read_text(encoding="utf-8")
    for asset in ("comic.js", "comic.css", "sprites.js"):  # a browser never mixes an old script with a new page
        html = html.replace(f'="{asset}"', f'="{asset}?v={hashlib.sha256((src / asset).read_bytes()).hexdigest()[:10]}"')
    page.write_text(html, encoding="utf-8")


def count_tests() -> int:
    n = 0
    for f in REPO.glob("*/tests/test_*.py"):
        n += len(re.findall(r"^\s+def test_", f.read_text(encoding="utf-8"), re.M))
    return n


if __name__ == "__main__":
    build()
