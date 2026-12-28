"""Read an email the way a person's screen does, and separately the way a program does.

A mail app hides anything styled to be invisible; a program (a spam filter, an AI assistant)
usually reads the lot. This walks an email's HTML and returns every piece of text in order,
each marked as shown or hidden, with the reason. Used by the summary laundering checker and
the phishing email analyser, so both agree on what "hidden" means.

It works out visibility from inline styles, simple class and id rules in <style> blocks,
inherited font size and colour, and the contrast between text and its background. So white
text on a blue button counts as shown, and white text on white counts as hidden.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser

NAMED = {"white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "blue": (0, 0, 255), "green": (0, 128, 0), "navy": (0, 0, 128),
         "gray": (128, 128, 128), "grey": (128, 128, 128), "silver": (192, 192, 192), "yellow": (255, 255, 0), "orange": (255, 165, 0),
         "snow": (255, 250, 250), "ivory": (255, 255, 240), "whitesmoke": (245, 245, 245), "ghostwhite": (248, 248, 255)}
VOID = {"br", "img", "hr", "meta", "link", "input", "wbr", "area", "base", "col", "source"}
BLOCK = {"p", "div", "tr", "li", "h1", "h2", "h3", "h4", "table", "ul", "ol", "blockquote", "section"}
SKIP = {"style", "script", "title", "head"}


def colour(value: str):
    """(r, g, b), "transparent", or None when it can't be read."""
    v = (value or "").strip().lower()
    if v in NAMED:
        return NAMED[v]
    if v == "transparent":
        return "transparent"
    m = re.match(r"#([0-9a-f]{3}|[0-9a-f]{6})\b", v)
    if m:
        h = m.group(1)
        h = "".join(c * 2 for c in h) if len(h) == 3 else h
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    m = re.match(r"rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)(?:[\s,/]+([\d.]+))?", v)
    if m:
        if m.group(4) is not None and float(m.group(4)) < 0.05:
            return "transparent"
        return tuple(min(255, int(m.group(i))) for i in (1, 2, 3))
    return None


def contrast(a, b) -> float:
    def lum(c):
        ch = [x / 255 for x in c]
        ch = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in ch]
        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def css(text: str) -> dict:
    out = {}
    for part in (text or "").split(";"):
        k, _, v = part.partition(":")
        if v:
            out[k.strip().lower()] = re.sub(r"\s*!important", "", v.strip().lower())
    return out


def number(v: str):
    m = re.match(r"-?\d*\.?\d+", v or "")
    return float(m.group(0)) if m else None


def font_px(value: str, parent: float) -> float:
    n = number(value)
    if n is None:
        return parent
    unit = re.sub(r"^-?[\d.]+", "", value).strip()
    return n * parent if unit == "em" else n * 16 if unit == "rem" else n * parent / 100 if unit == "%" else n * 4 / 3 if unit == "pt" else n


class View(HTMLParser):
    """After feed(): .segments [{text, why}], .links [{href, text, hidden}], .images."""

    def __init__(self, html: str = ""):
        super().__init__(convert_charrefs=True)
        self.segments, self.links, self.images, self._a = [], [], 0, None
        self.rules = {}
        for block in re.findall(r"(?is)<style[^>]*>(.*?)</style>", html):
            block = re.sub(r"(?s)@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", block)  # phone-only rules don't count
            for sel, body in re.findall(r"([^{}]+)\{([^{}]*)\}", block):
                for s in sel.split(","):
                    if re.fullmatch(r"(?:[a-z]+)?[.#][\w-]+", s.strip()):
                        self.rules.setdefault(re.sub(r"^[a-z]+", "", s.strip()), {}).update(css(body))
        # tag, reason hidden, font size, text colour, background, visibility
        self.stack = [("", None, 16.0, (0, 0, 0), (255, 255, 255), "visible")]
        if html:
            self.feed(html)
            self.close()

    @property
    def visible(self) -> str:
        return "".join(s["text"] for s in self.segments if not s["why"])

    @property
    def hidden(self) -> str:
        return " ".join(s["text"] for s in self.segments if s["why"])

    def _put(self, text, why):
        if self.segments and self.segments[-1]["why"] == why:
            self.segments[-1]["text"] += text
        elif text:
            self.segments.append({"text": text, "why": why})

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        _, why, size, fg, bg, vis = self.stack[-1]
        if tag == "img":
            self.images += 1
            if len(a.get("alt", "")) > 100:
                self._put(" " + a["alt"] + " ", why or "a very long image description, normally not shown")
            return
        if tag in VOID:
            if tag in ("br", "hr"):
                self._put("\n", why)
            return
        st = {}
        for key in ["." + c for c in a.get("class", "").split()] + (["#" + a["id"]] if a.get("id") else []):
            st.update(self.rules.get(key, {}))
        st.update(css(a.get("style", "")))
        if a.get("color"):
            st.setdefault("color", a["color"].lower())
        back = st.get("background-color") or st.get("background") or a.get("bgcolor", "")
        if back:
            c = colour(back)
            bg = c if isinstance(c, tuple) else bg if c == "transparent" else None  # None: an image or gradient, can't judge
        own = colour(st["color"]) if "color" in st else None
        fg = own or fg
        size = font_px(st["font-size"], size) if "font-size" in st else size
        vis = st.get("visibility", vis)
        reason = None
        num = lambda k: number(st.get(k, ""))  # noqa: E731
        if tag in SKIP:
            reason = "skip"
        elif st.get("display") == "none" or "hidden" in a:
            reason = "switched off with display:none"
        elif num("opacity") is not None and num("opacity") < 0.05:
            reason = "fully see-through (opacity 0)"
        elif "hidden" in st.get("overflow", "") and any(num(k) is not None and num(k) <= 1 for k in ("height", "max-height", "width", "max-width")):
            reason = "squashed into a box with no size"
        elif any((num(k) or 0) <= -500 for k in ("left", "top", "text-indent", "margin-left")):
            reason = "pushed off the edge of the screen"
        self.stack.append((tag, why or reason, size, fg, bg, vis))
        if tag == "a" and a.get("href"):
            self._a = {"href": a["href"].strip(), "text": "", "hidden": bool(self._why())}
        if tag in BLOCK:
            self._put("\n", self._why())

    def _why(self):
        _, why, size, fg, bg, vis = self.stack[-1]
        if why:
            return why
        if vis in ("hidden", "collapse"):
            return "switched off with visibility:hidden"
        if size <= 2:
            return f"shrunk to a {size:g}px font"
        if fg == "transparent":
            return "written in transparent text"
        if bg is not None and contrast(fg, bg) < 1.2:
            return "the same colour as the background"
        return None

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if tag == "a" and self._a:
            self._a["text"] = re.sub(r"\s+", " ", self._a["text"]).strip()
            self.links.append(self._a)
            self._a = None
        at = next((i for i in range(len(self.stack) - 1, 0, -1) if self.stack[i][0] == tag), None)
        if at is None:
            return  # a closing tag that was never opened
        if tag in BLOCK:
            self._put("\n", self._why())
        del self.stack[at:]

    def handle_data(self, data):
        why = self._why()
        if why == "skip":
            return
        self._put(data, why if data.strip() else (self.segments[-1]["why"] if self.segments else why))
        if self._a is not None:
            self._a["text"] += data

    def handle_comment(self, data):
        if data.strip() and not re.match(r"\s*(?:\[if|<!\[endif)", data):  # Outlook layout code
            self._put(" " + data + " ", "inside an HTML comment")
