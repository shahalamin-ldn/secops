"""A small Markdown reader for the site build: turns the repo's docs into page HTML and data.

Only what the docs use: headings, paragraphs, bullet and numbered lists, pipe tables, bold,
inline code and links. Text is escaped first, so a doc can't inject HTML into the site.
"""
from __future__ import annotations

import html
import re


def inline(text: str) -> str:
    t = html.escape(text, quote=False)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+|[\w./#-]+)\)",
               lambda m: f'<a href="{html.escape(m.group(2))}">{m.group(1)}</a>', t)
    return t


def plain(text: str) -> str:
    t = re.sub(r"`([^`]+)`", r"\1", text)
    t = re.sub(r"\*\*([^*]+)\*\*", r"\1", t)
    return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t).strip()


def cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split(" | ")]


def to_html(md: str, link_map: dict | None = None) -> str:
    out, lines, i = [], md.splitlines(), 0
    link_map = link_map or {}
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        m = re.match(r"(#{1,3})\s+(.*)", line)
        if m:
            level = len(m.group(1))
            slug = re.sub(r"[^a-z0-9]+", "-", plain(m.group(2)).lower()).strip("-")
            out.append(f'<h{level} id="{slug}">{inline(m.group(2))}</h{level}>')
            i += 1
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                if not (re.match(r"^\|[\s:|-]+\|?$", lines[i].strip()) and "-" in lines[i]):
                    rows.append(cells(lines[i]))
                i += 1
            head, body = rows[0], rows[1:]
            thead = "" if not any(head) else "<thead><tr>" + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead>"
            out.append('<div class="table-wrap"><table>' + thead + "<tbody>" +
                       "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in body) + "</tbody></table></div>")
        elif re.match(r"^(- |\d+\. )", line):
            ordered = bool(re.match(r"^\d+\. ", line))
            items = []
            while i < len(lines) and re.match(r"^(- |\d+\. )", lines[i]):
                items.append(re.sub(r"^(- |\d+\. )", "", lines[i]))
                i += 1
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{inline(x)}</li>" for x in items) + f"</{tag}>")
        else:
            para = []
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#|\||- |\d+\. )", lines[i]):
                para.append(lines[i].strip())
                i += 1
            text = " ".join(para)
            quote = text.startswith("> ")
            body = inline(text[2:] if quote else text)
            out.append(f"<blockquote><p>{body}</p></blockquote>" if quote else f"<p>{body}</p>")
    result = "\n".join(out)
    for old, new in link_map.items():
        result = result.replace(f'href="{old}"', f'href="{new}"')
    return result


def threats(md: str) -> dict:
    """Read the threat table and the score line out of toolbox/docs/threat-model.md."""
    rows = []
    for line in md.splitlines():
        if re.match(r"^\| T\d+ \|", line) and len(cells(line)) >= 7:
            c = cells(line)
            sm = re.search(r"\b(Covered|Partial|Gap)\b", c[5])
            status = sm.group(1).lower() if sm else "partial"
            note = plain(re.sub(r"^\*\*[^*]+\*\*[.,]?\s*", "", c[5]))
            rows.append({"id": c[0], "title": plain(c[1]), "owasp": plain(c[2]), "atlas": plain(c[3]),
                         "defence": plain(c[4]), "status": status, "note": note, "proof": plain(c[6])})
    boundaries = []
    in_b = False
    for line in md.splitlines():
        if line.startswith("| Boundary |"):
            in_b = True
            continue
        if in_b:
            if not line.startswith("|"):
                break
            c = cells(line)
            if len(c) >= 3 and not re.match(r"^[\s:-]+$", c[0]):
                boundaries.append({"name": plain(c[0]), "crosses": plain(c[1]), "worry": plain(c[2])})
    score = re.search(r"\*\*Score:\*\*\s*([^.]+)\.", md)
    return {"threats": rows, "boundaries": boundaries, "score": score.group(1) if score else ""}
