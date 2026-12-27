"""Turn a tool's STUDY.md into the HTML of its study guide panel on the website.

STUDY.md is written in plain Markdown so it also reads well on GitHub. Only the handful of
features the guides use are supported: ## headings, paragraphs, - and 1. lists, **bold**,
`code`, [links](url), and Q:/A: pairs under "Check yourself", which become click-to-reveal
answers. Everything is HTML-escaped first, so a guide can't inject markup into the page.
"""

from __future__ import annotations

import html
import re

REQUIRED = ["In one sentence", "The analogy", "How it works", "Words to know",
            "The AI-agent angle", "Its limits", "Try it", "Check yourself"]


def inline(text: str) -> str:
    out = html.escape(text, quote=True)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", out)
    out = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+|\.\./[^)\s]*)\)", r'<a href="\2">\1</a>', out)
    return out


def parse(md: str) -> tuple[str, list[tuple[str, list[str]]]]:
    """Return (title, [(heading, lines), ...])."""
    title, sections = "", []
    for line in md.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
        elif line.startswith("## "):
            sections.append((line[3:].strip(), []))
        elif sections:
            sections[-1][1].append(line)
    return title, sections


def blocks(lines: list[str]) -> str:
    out, para, items, kind = [], [], [], None

    def flush():
        nonlocal para, items, kind
        if para:
            out.append(f"<p>{inline(' '.join(para))}</p>")
            para = []
        if items:
            out.append(f"<{kind}>" + "".join(f"<li>{inline(i)}</li>" for i in items) + f"</{kind}>")
            items, kind = [], None

    q = None
    for raw in lines + [""]:
        line = raw.strip()
        if line.startswith("Q: "):
            flush()
            q = line[3:]
        elif line.startswith("A: ") and q is not None:
            out.append(f'<details class="study-q"><summary>{inline(q)}</summary><p>{inline(line[3:])}</p></details>')
            q = None
        elif m := re.match(r"^(-|\d+\.)\s+(.*)", line):
            want = "ul" if m.group(1) == "-" else "ol"
            if para or (kind and kind != want):
                flush()
            kind = want
            items.append(m.group(2))
        elif not line:
            flush()
        else:
            if items:
                flush()
            para.append(line)
    return "\n".join(out)


def render(md: str) -> str:
    title, sections = parse(md)
    body = []
    for heading, lines in sections:
        cls = " study-check" if heading == "Check yourself" else ""
        body.append(f'<section class="study-sec{cls}"><h3>{inline(heading)}</h3>\n{blocks(lines)}</section>')
    name = title.split(":", 1)[-1].strip() if ":" in title else title
    return (f'<header class="study-head"><p class="study-kicker">study guide</p><h2 id="study-title">{inline(name)}</h2>'
            f'<button type="button" class="study-close" id="study-close" aria-label="Close the study guide">close</button></header>\n'
            + "\n".join(body))


def missing(md: str) -> list[str]:
    _, sections = parse(md)
    have = {h for h, _ in sections}
    return [h for h in REQUIRED if h not in have]
