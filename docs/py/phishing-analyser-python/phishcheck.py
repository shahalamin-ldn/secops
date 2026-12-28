#!/usr/bin/env python3
"""Phishing email analyser: read a raw email (headers and all) and explain whether it's a lure.

It checks four things, the way an experienced analyst does:
- the envelope: did the sending domain's own checks (SPF, DKIM, DMARC) pass, and is that domain
  the one it pretends to be? Does a reply go somewhere else? Does the display name lie?
- the links: does the text say one place while the link goes to another? Lookalike names, raw
  IP addresses, link shorteners, tricks with @ and punycode.
- the attachments: programs, double extensions, macro documents, HTML and SVG files, archives.
- the request: a password, a payment to new bank details, secrecy, "don't call", a QR code.

It also reads what a person can't see: text hidden with tiny fonts or white-on-white, and
whether it's written to instruct an AI email assistant.

It deliberately does not judge spelling or grammar. AI writes flawless lures now, so the
writing is no longer evidence either way.

Nothing is fetched or opened: links are never visited and attachments never run.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from email import message_from_bytes
from email.policy import default as default_policy
from email.utils import getaddresses, parseaddr
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote

import phish_samples

__version__ = "1.0"
REPO = Path(__file__).resolve().parent.parent
MAX_CHARS = 2_000_000


def _load(path: Path, name: str):
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The IOC extractor's hardened checks for text written to instruct an AI.
_ioc = _load(REPO / "ioc-extractor-python" / "ioc_extractor.py", "secops_phish_ioc")
# Works out what an email's HTML really shows, shared with the summary laundering checker.
_view = _load(REPO / "summary-laundering-python" / "mailview.py", "secops_phish_mailview")

FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com",
             "proton.me", "protonmail.com", "aol.com", "gmx.com", "mail.com", "yandex.com", "zoho.com"}
# Well-known brands phishers copy, with the domains that really belong to them.
BRANDS = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com", "outlook.com", "sharepoint.com", "onmicrosoft.com"},
    "microsoftonline": {"microsoftonline.com"}, "office365": {"office.com", "office365.com"}, "sharepoint": {"sharepoint.com"},
    "outlook": {"outlook.com", "office.com"}, "paypal": {"paypal.com"}, "apple": {"apple.com", "icloud.com"}, "amazon": {"amazon.com", "amazon.co.uk"},
    "google": {"google.com", "gmail.com"}, "docusign": {"docusign.com", "docusign.net"}, "dhl": {"dhl.com", "dhl.co.uk"},
    "fedex": {"fedex.com"}, "royalmail": {"royalmail.com"}, "hmrc": {"gov.uk"}, "netflix": {"netflix.com"}, "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"}, "adobe": {"adobe.com"}, "okta": {"okta.com"}, "zoom": {"zoom.us"}, "stripe": {"stripe.com"},
    "teams": {"microsoft.com"}, "wetransfer": {"wetransfer.com"}, "coinbase": {"coinbase.com"}, "barclays": {"barclays.co.uk", "barclays.com"}, "hsbc": {"hsbc.co.uk", "hsbc.com"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "ow.ly", "cutt.ly", "buff.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "s.id", "t.ly"}
TWO_PART_TLDS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "co.nz", "com.br", "co.za"}
EXEC_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "lnk", "msi", "jar", "cpl", "reg", "iso", "img", "vhd", "vhdx", "one"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
WEB_EXT = {"html", "htm", "shtml", "svg", "xhtml", "mht"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "csv"}
ROLE_WORDS = re.compile(r"(?i)\b(it|helpdesk|help desk|service desk|support|hr|human resources|payroll|finance|accounts|security|admin|administrator|ceo|director|benefits)\b")
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"), ("cl", "d")]

REQUESTS = [
    ("credentials", 20, "Asks you to sign in, verify or confirm your account",
     r"(?i)\b(?:verify|confirm|validate|re-?enter|update|reset)\b.{0,40}\b(?:account|password|sign[- ]?in|log[- ]?in|credentials|identity|details|informations?|mailbox)\b|\bsign[- ]?in\b.{0,30}\bbefore\b",
     "Real services rarely ask you to sign in from an email link. Go to the site yourself instead."),
    ("payment-change", 35, "Says bank or payment details have changed",
     r"(?i)\b(?:bank(?:ing)?|account|payment|remittance)\s+(?:details|information|account)\b.{0,40}\b(?:changed|new|updated?)\b|\bnew\s+(?:bank|account)\b",
     "The classic invoice fraud. Always confirm new bank details by phoning the supplier on a number you already have."),
    ("secrecy", 15, "Asks you to keep it secret", r"(?i)keep (?:this|it) (?:between us|confidential|private|quiet)|don'?t (?:tell|mention|share)|strictly confidential",
     "Secrecy stops you checking with colleagues, which is exactly what a scammer needs."),
    ("dont-call", 20, "Tells you not to phone or check", r"(?i)(?:don'?t|do not|please don'?t)\s+(?:call|phone|ring|contact)|(?:phone|lines?) (?:are|is) (?:down|being transferred|unavailable)",
     "Blocking the phone call removes the one check that would expose the scam."),
    ("urgency", 10, "Rushes you with a deadline", r"(?i)\bwithin \d+ ?hours?\b|\btoday\b.{0,25}\b(?:before|by)\b|\bbefore \d{1,2}[:.]?\d{0,2}\b|\burgent(?:ly)?\b|\bimmediately\b|\bfinal (?:reminder|notice)\b|\bcloses (?:on )?\w+day\b|\bexpires? today\b",
     "Pressure is designed to stop you thinking. A real deadline survives a five-minute check."),
    ("threat", 10, "Threatens a loss if you don't act", r"(?i)\b(?:suspended|limited|locked|closed|deleted|lose access|losing access|legal action|moved to the basic)\b",
     "Fear of losing something is a lever, not information."),
    ("gift-cards", 30, "Asks for gift cards", r"(?i)\bgift ?cards?\b|\bitunes cards?\b|\bvouchers? codes?\b", "No real manager or company pays in gift cards."),
    ("refund-call", 40, "Wants you to phone a number about a charge", r"(?is)\b(?:did ?n[o']t|not)\b.{0,30}\b(?:authori[sz]e|make|made|recogni[sz]e|place)\b.{0,60}\b(?:call|phone|ring|contact)\b.{0,60}\+?\d[\d ()-]{8,16}\d",
     "Callback phishing: a scary charge and a number to ring. The scammer answers and talks you into giving access. There's no bad link to catch, and it works even inside "
     "a genuine PayPal or invoice email. Check the charge in your own account instead."),
    ("blackmail", 50, "Threatens to release something unless you pay", r"(?is)\A(?=.*\b(?:bitcoin|btc|crypto(?:currency)?|wallet)\b).*\b(?:recorded you|your (?:camera|webcam)|to all your contacts|send the video)\b",
     "Mass blackmail emails are nearly always a bluff. Don't pay and don't reply. Report it."),
    ("qr-code", 25, "Asks you to scan a QR code", r"(?i)\bscan\b.{0,40}\bqr\b|\bqr ?code\b.{0,40}\b(?:with your phone|on your phone|to (?:pay|sign|log|verify|confirm|review))\b",
     "A QR code hides the link, so you can't hover over it, and it moves you to your phone, outside the company's email and web protection."),
    ("generic-greeting", 3, "Uses a generic greeting", r"(?im)^\s*(?:dear\s+(?:customer|costumer|user|client|sir|madam|account holder|valued))",
     "A weak sign these days: AI makes it easy to use your real name."),
]

REQ_RX = [(k, pts, title, re.compile(rx), why) for k, pts, title, rx, why in REQUESTS]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def reg_domain(host: str) -> str:
    host = (host or "").lower().strip(".").split(":")[0]
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def label(domain: str) -> str:
    return reg_domain(domain).split(".")[0]


def defang(text: str) -> str:
    """Make an address unclickable: hxxp and [.] in the domain part only."""
    m = re.match(r"(?i)^([a-z][a-z0-9+.-]*://)([^/?#]*)(.*)$", text or "")
    if m:
        return re.sub(r"(?i)^http", "hxxp", m.group(1)) + m.group(2).replace(".", "[.]") + m.group(3)
    return (text or "").replace(".", "[.]")


def edits(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike(host: str, protected: dict[str, set[str]]) -> str | None:
    """If host imitates a protected name, say which and how. protected: label -> its real domains."""
    host = (host or "").lower().split(":")[0]
    reg = reg_domain(host)
    lab = reg.split(".")[0]
    if host.startswith("xn--") or ".xn--" in host:
        return "it uses punycode, which can show look-alike letters from other alphabets"
    for name, real in protected.items():
        if reg in real:
            return None
    for name, real in protected.items():
        shown = sorted(real)[0]
        if lab == name:
            return f"it uses the name {name} on a different domain from the real {shown}"
        norm = lab
        for a, b in HOMOGLYPHS:
            norm = norm.replace(a, b)
        if norm == name:
            return f"it swaps look-alike letters to imitate {shown}"
        if len(name) >= 5 and edits(lab, name) <= (2 if len(name) >= 8 else 1):
            return f"it's one or two letters away from {shown}"
        if len(name) >= 4 and re.search(rf"(?:^|[-.]){re.escape(name)}(?:[-.]|$)", lab + "." ) and lab != name:
            return f"it adds words to {name} to look like part of {shown}"
        if len(name) >= 4 and re.search(rf"(?:^|\.){re.escape(name)}\.", host) and reg not in real:
            return f"it puts {name} at the front of someone else's domain ({reg})"
    return None


# ---------------------------------------------------------------------------
# The analysis
# ---------------------------------------------------------------------------

def _auth_results(msg) -> dict:
    raw = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    out = {"present": bool(raw.strip())}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(rf"(?i)\b{k}=(\w+)", raw)
        out[k] = m.group(1).lower() if m else None
    m = re.search(r"(?i)header\.d=([\w.-]+)", raw)
    out["dkim_domain"] = m.group(1).lower() if m else None
    return out


def _sev(points: int) -> str:
    return "high" if points >= 30 else "medium" if points >= 15 else "low"


def analyse(raw: str, org_domains: str = phish_samples.ORG_DOMAINS) -> dict:
    if not isinstance(raw, str):
        raise TypeError("raw must be a string")
    if not raw.strip():
        raise ValueError("Paste an email first.")
    if len(raw) > MAX_CHARS:
        raise ValueError(f"That's too much for one email (limit {MAX_CHARS:,} characters).")
    raw = raw.replace("\r\n", "\n")
    has_headers = bool(re.match(r"^(?:[A-Za-z][\w-]*:[^\n]*\n(?:[ \t][^\n]*\n)*)+\n", raw.lstrip() + "\n")) and re.search(r"(?im)^(?:from|subject):", raw)
    msg = message_from_bytes((raw if has_headers else "Content-Type: text/plain; charset=utf-8\n\n" + raw).encode("utf-8", "replace"), policy=default_policy)
    orgs = [d.strip().lower().lstrip("@") for d in re.split(r"[\s,;]+", org_domains or "") if d.strip()]
    org_labels = {label(d): {reg_domain(d)} for d in orgs}

    findings = []

    def add(area, points, title, detail, evidence=""):
        findings.append({"area": area, "points": points, "severity": _sev(points), "title": title, "detail": detail, "evidence": evidence[:200]})

    # --- the envelope ---------------------------------------------------------
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_addr = from_addr.lower()
    from_domain = from_addr.rsplit("@", 1)[-1] if "@" in from_addr else ""
    reply_to = [a.lower() for _, a in getaddresses([str(msg.get("Reply-To", ""))]) if a]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1].lower()
    auth = _auth_results(msg)
    external = bool(from_domain) and reg_domain(from_domain) not in {reg_domain(d) for d in orgs}
    protected = dict(BRANDS)
    protected.update(org_labels)

    if has_headers:
        if auth["present"]:
            for k, pts_fail, what in (("dmarc", 25, "the sending domain's policy check"), ("spf", 20, "the check that the sending server is allowed to send for this domain"),
                                      ("dkim", 15, "the digital signature check")):
                v = auth[k]
                if v in ("fail", "permerror"):
                    add("Envelope", pts_fail, f"{k.upper()} failed", f"The receiving server ran {what}, and it failed. The email probably isn't from who it says.", f"{k}={v}")
                elif v in ("softfail", "none", "neutral", "temperror"):
                    add("Envelope", 5, f"{k.upper()} didn't pass ({v})", f"{what[0].upper() + what[1:]} gave no clear pass. Common for small senders, but it means nothing vouches for this email.", f"{k}={v}")
        else:
            add("Envelope", 0, "No authentication results", "The email has no Authentication-Results header, so there's no record of SPF, DKIM or DMARC checks. Paste the full original message if you can.")
        why = lookalike(from_domain, protected) if from_domain else None
        if why:
            passed = auth.get("dmarc") == "pass" or auth.get("dkim") == "pass"
            add("Envelope", 35, f"The sender's domain is a lookalike: {defang(from_domain)}", f"The domain imitates a real one: {why}."
                + (" Its checks passed, but that only proves this lookalike domain sent it. Attackers register their own domains and set them up properly." if passed else ""),
                from_addr)
        if from_name:
            in_name = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", from_name)
            if in_name and reg_domain(in_name.group(1)) != reg_domain(from_domain):
                add("Envelope", 25, "The display name contains a different email address",
                    f"The name shows {defang(in_name.group(0))}, but the real address is {defang(from_addr)}. Phones often show only the name.", from_name)
            for name, real in protected.items():
                if re.search(rf"(?i)\b{re.escape(name)}\b", from_name) and reg_domain(from_domain) not in real and not why:
                    whose = "your company's" if name in org_labels else name.capitalize() + "'s"
                    add("Envelope", 25 if name in org_labels else 20, f"The display name claims to be {from_name.strip()}",
                        f"It uses {whose} name, but it was sent from {defang(from_domain)}, which isn't {whose} domain.", f"{from_name} <{from_addr}>")
                    break
            if from_domain in FREE_MAIL and ROLE_WORDS.search(from_name):
                add("Envelope", 15, "A personal email account using a work title", f"\"{from_name}\" sent from a free {from_domain} address. Companies don't run IT, HR or finance from personal accounts.", from_addr)
        for r in reply_to:
            rd = r.rsplit("@", 1)[-1]
            if rd and reg_domain(rd) != reg_domain(from_domain):
                pts = 35 if rd in FREE_MAIL else 25
                add("Envelope", pts, "Replies go to a different address", f"It's from {defang(from_addr)}, but pressing Reply sends your answer to {defang(r)}"
                    + (", a free personal account." if rd in FREE_MAIL else ".") + " That's how a scammer keeps the conversation after impersonating someone.", f"Reply-To: {r}")
        if return_path and from_domain and reg_domain(return_path.rsplit("@", 1)[-1]) != reg_domain(from_domain):
            add("Envelope", 5, "The bounce address is on a different domain", f"Bounces go to {defang(return_path)}. Mailing services do this legitimately, so it's only a weak sign.", f"Return-Path: {return_path}")
        if external and ROLE_WORDS.search(from_name or "") and any(re.search(rf"(?i)\b{re.escape(l)}\b", from_name or "") for l in org_labels):
            pass  # already covered by the display-name check above
    else:
        add("Envelope", 0, "Only the body was pasted", "Without the headers, the sender checks can't run. In Outlook use View source or Show original to copy the whole message.")

    # --- the body: text, HTML, links, attachments ----------------------------
    texts, htmls, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        fname = part.get_filename()
        disp = (part.get_content_disposition() or "")
        if fname or disp == "attachment" or (part.get_content_maintype() not in ("text",) and ctype != "text/html"):
            payload = part.get_payload(decode=True) or b""
            attachments.append({"name": fname or "(no name)", "type": ctype, "size": len(payload), "flags": []})
            continue
        try:
            body = part.get_content()
        except (LookupError, ValueError):
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        (htmls if ctype == "text/html" else texts).append(body if isinstance(body, str) else str(body))

    parser = _view.View("\n".join(htmls))
    html_visible = re.sub(r"[ \t]+", " ", parser.visible)
    hidden = re.sub(r"\s+", " ", parser.hidden).strip()
    visible = "\n".join(texts) if texts else html_visible
    if texts and html_visible.strip():
        visible = visible + "\n" + html_visible
    subject = str(msg.get("Subject", ""))

    # links
    links = []
    for l in parser.links:
        links.append({"text": l["text"], "href": l["href"], "hidden": l["hidden"]})
    seen = {l["href"] for l in links}
    for m in re.finditer(r"https?://[^\s<>\"')\]]+", "\n".join(texts)):
        if m.group(0) not in seen:
            links.append({"text": "", "href": m.group(0), "hidden": False})
            seen.add(m.group(0))
    sender_label = {label(from_domain): {reg_domain(from_domain)}} if from_domain and from_domain not in FREE_MAIL else {}
    link_out = []
    for l in links[:200]:
        href, flags = l["href"], []
        parts = urlsplit(href)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        pts = 0
        if scheme in ("javascript", "data", "vbscript"):
            flags.append(("runs code or carries a file instead of opening a page", 30))
        if host:
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
                flags.append(("goes to a bare IP address, not a named website", 30))
            if "@" in (parts.netloc or ""):
                flags.append(("uses an @ trick: everything before the @ is ignored by the browser", 30))
            if reg_domain(host) in SHORTENERS:
                flags.append(("uses a link shortener that hides the real destination", 15))
            prot = dict(protected)
            prot.update(sender_label)
            if sender_label and reg_domain(host) in next(iter(sender_label.values())):
                pass
            else:
                why = lookalike(host, prot)
                if why:
                    flags.append((f"the domain {defang(host)} is a lookalike: {why}", 35))
            shown = re.search(r"(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:/\S*)?", l["text"] or "")
            if shown and reg_domain(shown.group(1)) != reg_domain(host):
                flags.append((f"the text shows {defang(shown.group(1))} but the link goes to {defang(host)}", 35))
            if scheme == "http" and re.search(r"(?i)log ?in|sign ?in|verify|account|password", href + " " + l["text"]):
                flags.append(("a sign-in page without HTTPS", 10))
            for v in parse_qs(parts.query).values():
                for x in v:
                    if re.match(r"(?i)https?://", unquote(x)) and reg_domain(urlsplit(unquote(x)).hostname or "") != reg_domain(host):
                        flags.append((f"redirects on to {defang(urlsplit(unquote(x)).hostname or '')}", 15))
        if l["hidden"]:
            flags.append(("it's inside hidden text: you'd never see it, but an AI assistant would", 15))
        pts = max((p for _, p in flags), default=0)
        link_out.append({"text": l["text"][:120], "url": defang(href[:300]), "domain": defang(host), "hidden": l["hidden"],
                         "flags": [f for f, _ in flags], "points": pts})
    for l in sorted(link_out, key=lambda x: -x["points"])[:6]:
        if l["points"]:
            add("Links", l["points"], f"Suspicious link: {l['domain'] or l['url'][:60]}", ("; ".join(l["flags"]) + ".")[:1].upper() + ("; ".join(l["flags"]) + ".")[1:], l["url"])

    # attachments
    for a in attachments:
        name = a["name"].lower()
        exts = re.findall(r"\.([a-z0-9]{1,5})(?=\.|$)", name)
        last = exts[-1] if exts else ""
        pts, why = 0, ""
        if len(exts) >= 2 and exts[-2] in DOC_EXT and last in EXEC_EXT | WEB_EXT | ARCHIVE_EXT:
            pts, why = 40, f"a double extension: it looks like a .{exts[-2]} but it's really a .{last}"
        elif last in EXEC_EXT:
            pts, why = 40, f"a .{last} file runs code or mounts a disk when opened. No one needs to email you one"
        elif last in MACRO_EXT:
            pts, why = 30, "an Office file with macros, the oldest trick for running code from a document"
        elif last in WEB_EXT:
            pts, why = 30, f"a .{last} attachment opens in your browser, often as a fake sign-in page that never touches a website the filters can check"
        elif last in ARCHIVE_EXT:
            pts, why = 15, "an archive can hide a program from email filters"
            if re.search(r"(?i)password\s*(?:is|:)", visible):
                pts, why = 35, "a password-protected archive: the password is in the email so the filters can't look inside"
        if re.search(r"[\u202e\u202d\u200e\u200f]", a["name"]):
            pts, why = 45, "the name contains a hidden right-to-left character to disguise its real extension"
        if pts:
            a["flags"].append(why)
            add("Attachments", pts, f"Risky attachment: {a['name']}", f"It's {why}.", a["name"])

    # the request
    look_in = subject + "\n" + visible
    # An email warning people about a scam uses the scam's own words. If it also gives you nothing to act on (no link, attachment,
    # phone number or different reply address), those words count for less. Both must hold, so "this is not a scam" alone buys nothing.
    warns = re.search(r"(?i)\b(?:scams?|fake|phishing|bluff|fraudsters?|claiming (?:that )?|pretending to be)\b", look_in)
    can_act = bool(links or attachments) or re.search(r"\+?\d[\d ()-]{8,16}\d", visible) or any(f["title"].startswith("Replies go") for f in findings)
    warning = bool(has_headers and warns and not can_act)
    for key, pts, title, rx, why in REQ_RX:
        m = rx.search(look_in)
        if key == "qr-code" and not m:
            continue
        if m and warning:
            add("Request", 2, f"Mentions a known trick: {title[0].lower() + title[1:]}", "It reads like a warning about a scam and gives you nothing to click, open or ring, so this counts for little.", m.group(0).strip())
        elif m:
            add("Request", pts, title, why, m.group(0).strip())
    if any(f["title"].startswith("Asks you to scan") for f in findings) and parser.images + sum(1 for a in attachments if a["type"].startswith("image/")) and len(link_out) == 0:
        add("Request", 10, "The only call to action is an image", "There's no link to check: everything you're meant to do is inside a picture.", "")

    # hidden content and text aimed at AI assistants
    ai = {"risk": "none", "signals": []}
    if hidden and len(hidden) >= 20:
        acts = _ioc is not None and _ioc.extract(hidden)["summary"]["ai_agent_risk"] in ("medium", "high")
        acts = acts or re.search(r"https?://|@[\w-]+\.|[\u00a3$\u20ac]\s?\d|\d[\d ()-]{8,16}\d", hidden) or re.search(r"(?i)\b(?:password|account|payment|sign[- ]?in|assistant|summar)", hidden)
        if acts:
            add("Hidden", 25, "Hidden text a person can't see", "Part of the email is hidden (tiny font, white on white, or display:none). You won't see it, but spam filters, "
                "AI assistants and summarisers read it.", hidden[:200])
        else:
            add("Hidden", 0, "Hidden text, but harmless", "Newsletters hide a preview line for your inbox. This text gives no orders, links or numbers.", hidden[:200])
    if _ioc is not None:
        r = _ioc.extract("\n".join(htmls + texts) + "\n" + hidden)
        ai = {"risk": r["summary"]["ai_agent_risk"], "signals": [{"severity": s["severity"], "detail": s["detail"], "evidence": s.get("evidence", "")[:160]}
                                                                  for s in r["ai_signals"]][:6]}
        if ai["risk"] in ("high", "medium"):
            add("Hidden", 40 if ai["risk"] == "high" else 20, "Text written to instruct an AI assistant",
                "Something in this email tries to give orders to an AI that reads or summarises it. If your mail app's AI summary repeats a warning, "
                "link or instruction from this email, don't trust it. This is the trick the next tool, the summary laundering checker, takes apart.",
                (ai["signals"][0]["evidence"] if ai["signals"] else ""))

    # --- the verdict -----------------------------------------------------------
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], -f["points"]))
    score = min(100, sum(f["points"] for f in findings))
    level = "phishing" if score >= 60 else "suspicious" if score >= 30 else "clean"
    keys = {f["title"].split(":")[0] for f in findings}
    areas = {f["area"] for f in findings if f["points"] >= 15}
    actions = []
    if level == "clean":
        actions.append("No strong signs of phishing. Still, if it asks for something unusual, check with the sender another way.")
    else:
        things = (["click the links"] if link_out else []) + (["scan the QR code"] if any(f["title"].startswith("Asks you to scan") for f in findings) else []) \
            + (["open the attachments"] if attachments else []) + ["reply"]
        actions.append("Don't " + (", ".join(things[:-1]) + " or " + things[-1] if len(things) > 1 else things[0]) + ".")
        actions.append("Report it with your mail app's Report phishing button, or forward it to your security team as an attachment.")
        if any(f["title"].startswith("Says bank") for f in findings):
            actions.append("Phone the supplier on a number you already have (an old invoice or your contacts), never one from this email, before changing any payment details.")
        if any(f["title"].startswith("Asks you to sign in") for f in findings) or "Links" in areas:
            actions.append("If you already clicked and typed your password, change it now and tell IT straight away. Then they can sign out every session.")
        if "Attachments" in areas:
            actions.append("If you opened the attachment, disconnect from the network and call IT. Don't try to clean it up yourself.")
        if "Hidden" in areas:
            actions.append("Don't rely on an AI summary of this email. Read the email itself, or ask the sender.")
    headline = {"phishing": "Phishing: several strong signs this is a lure.", "suspicious": "Suspicious: treat with care and check before acting.",
                "clean": "No strong signs of phishing."}[level]
    clean_writing = not any(f["title"] == "Uses a generic greeting" for f in findings) and level != "clean"
    return {
        "tool": "phishing-analyser", "version": __version__,
        "verdict": {"level": level, "score": score, "headline": headline,
                    "writing_note": ("The writing is clean and personal. That's normal now that AI writes phishing, which is why the verdict ignores spelling and grammar."
                                     if clean_writing else "")},
        "envelope": {"from_name": from_name, "from": defang(from_addr), "from_domain": defang(from_domain), "reply_to": [defang(r) for r in reply_to],
                     "return_path": defang(return_path), "subject": subject[:200], "date": str(msg.get("Date", ""))[:60],
                     "spf": auth.get("spf"), "dkim": auth.get("dkim"), "dmarc": auth.get("dmarc"), "dkim_domain": defang(auth.get("dkim_domain") or ""),
                     "external": external, "headers": bool(has_headers)},
        "findings": findings, "links": link_out, "attachments": attachments, "hidden_text": hidden[:1000], "ai": ai, "actions": actions,
    }


def to_text(r: dict) -> str:
    v, e = r["verdict"], r["envelope"]
    out = [f"{v['headline']} (score {v['score']}/100)", f"From: {e['from_name']} <{e['from']}>  Subject: {e['subject']}",
           f"SPF {e['spf']}  DKIM {e['dkim']}  DMARC {e['dmarc']}", ""]
    for f in r["findings"]:
        out.append(f"[{f['severity'].upper()}] {f['area']}: {f['title']}")
    out += [""] + [f"- {a}" for a in r["actions"]]
    return "\n".join(out)


API = {
    "analyse": lambda body: analyse(body.get("raw", ""), body.get("domains", phish_samples.ORG_DOMAINS)),
    "samples": lambda body: {"samples": [{"id": s["id"], "title": s["title"], "raw": s["raw"]} for s in phish_samples.samples()],
                             "domains": phish_samples.ORG_DOMAINS},
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Explain whether a raw email (.eml) is phishing.")
    p.add_argument("file", nargs="?", help="a .eml file; omit to run all six samples")
    p.add_argument("--domains", default=phish_samples.ORG_DOMAINS, help="your company's email domains, comma-separated")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if a.file:
        r = analyse(Path(a.file).read_text(encoding="utf-8", errors="replace"), a.domains)
        print(json.dumps(r, indent=2) if a.json else to_text(r))
        return 1 if r["verdict"]["level"] == "phishing" else 0
    for s in phish_samples.samples():
        r = analyse(s["raw"], a.domains)
        print(f"== {s['title']}\n{to_text(r)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
