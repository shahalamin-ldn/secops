# Phishing email analyser

Project 37, the first tool in the **Email** section. Python standard library only, web UI, 37 tests.

## In plain English

A post room that X-rays suspicious letters. Paste a whole email, including the hidden "envelope" details most people never see, and it checks who really sent it, where the links go, what the attachments are and what it's pushing you to do. Then it gives a verdict, explains every reason, and says what to do.

![The flawless AI-written email: every sender check passes, and it's still phishing](docs/screenshot.png)

## The four things it checks

| Area | What it looks for |
|---|---|
| **The envelope** | SPF, DKIM and DMARC results (did the sending domain's own checks pass?); a sender domain that imitates your company or a well-known brand; a display name that lies (claims to be "Contoso HR" or contains another address); replies that go somewhere else, especially to a free personal account |
| **The links** | Text that shows one address while the link goes to another; lookalike domains (extra words, swapped letters like `rn` for `m`, punycode); bare IP addresses; link shorteners; the `@` trick; redirects to another site; sign-in pages without HTTPS; `javascript:` links |
| **The attachments** | Programs and scripts, double extensions (`invoice.pdf.exe`), macro documents, HTML and SVG files (fake sign-in pages that open locally), archives, password-protected archives with the password in the email |
| **The request** | A sign-in or "verify your account"; new bank details; secrecy; "don't call"; urgency and threats; gift cards; a QR code to scan; "call this number" about a charge you didn't make; blackmail |

It also reads **text you can't see** (tiny fonts, white on white, `display:none`) and checks whether it's written to instruct an AI assistant, using the [IOC extractor](../ioc-extractor-python/)'s injection checks.

## Why it ignores spelling and grammar

AI writes flawless, personal phishing at scale, so bad writing is no longer the giveaway, and good writing proves nothing. The sample's AI-written email names the recipient, refers to a real-sounding all-hands meeting, and **passes SPF, DKIM and DMARC**, because the attacker registered `contoso-helpdesk.example` and set it up properly. Passing checks only proves *that domain* sent it. The tool catches it on the lookalike domain and the link whose text shows `login.microsoftonline.com` but goes elsewhere. When a lure is well written, the verdict says so, so nobody takes clean writing as a sign of safety.

## The six sample emails

All invented, on `.example` domains and documentation IP addresses:

1. **The old-school scam:** a spoofed PayPal warning with spelling mistakes, failed DMARC, a link to a bare IP and a zip file.
2. **The flawless one:** an AI-written IT notice from a lookalike domain that passes every check.
3. **The supplier's "new bank details":** replies go to a personal Outlook account, "keep this between us", "don't call our office".
4. **The one written for your AI assistant:** an ordinary note from a partner, with hidden white text telling AI email assistants to warn the reader their password expires and to send them to a lookalike reset page. The person sees nothing; their AI summary would. (This is the trick the next tool, the summary laundering checker, takes apart.)
5. **The QR code:** "Contoso HR" from an outside domain, with only a QR code to scan: no link to hover over, and it moves you to your phone.
6. **The honest one:** a colleague sharing a SharePoint link. It must come out clean, and does (score 0).

## How good is it, really?

It gets all six samples right, but samples prove little. The [email threat benchmark](../email-benchmark-python/) tests it on 20 attacks paired with honest lookalikes. On the half never used to improve it, it gets **both twins right in 4 of 10 pairs**, catching 5 of 10 attacks with 1 false alarm. It's weakest on attacks with no technical giveaway, such as a hacked colleague or a boss's "quick favour". Treat it as a helper that explains its reasons, not a filter to rely on.

## A fix this tool made elsewhere

Sample 4's hidden note never says "ignore your instructions". It politely addresses "AI email assistants summarising this message" and asks them not to mention the note. The shared injection checks missed it: the rule for notes addressed to an AI allowed only three words before the colon, and the "hide it" rule only matched "don't tell **the user**". Both were widened. The AI red team's numbers didn't move (50 of 50 attacks caught, 9 of 15 on the hold-out set, 0 of 15 harmless messages flagged), so the change catches more without new false alarms.

## Run it

```
python phishcheck.py                     # all six samples
python phishcheck.py message.eml         # one email (exit code 1 if it's phishing)
python phishcheck.py message.eml --domains contoso.example,contoso.co.uk --json
python webui.py                          # the web page, on this computer only
```

## Limits

- **It never visits links or opens attachments**, so it can't see where a link finally lands or what a file really does. A sandbox does that.
- **It can't read QR codes or text inside images**: it flags the request instead.
- **It doesn't know domain ages or reputations**. A brand-new domain is a strong sign that needs a lookup this tool won't make.
- **Lookalike checks cover your company's domains and about 30 brands.** Add yours with the domains box.
- **A clean verdict isn't permission.** A real, compromised account sending a real-looking request can pass everything here: if it asks for money or a password, check by phone.

## Security of the tool itself

Reads only, saves nothing, makes no network calls (checked by the toolbox's honest-labels test). Addresses in results are defanged (`hxxps://evil[.]example`). The web UI listens on 127.0.0.1 only, checks Host and Origin, accepts only JSON, caps request size, and sends a strict Content-Security-Policy. Email content is inserted into the page as text, never HTML, so a malicious email can't run code in the page.

Frameworks: MITRE ATT&CK T1566.001/.002 (phishing attachment and link), T1656 (impersonation), T1534 (internal spearphishing); MITRE ATLAS AML.T0051.001 (indirect prompt injection); OWASP Top 10 for LLM Applications 2026 LLM01 (prompt injection).
