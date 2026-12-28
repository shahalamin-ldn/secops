# Study guide: Phishing email analyser

## In one sentence

It reads a whole email, envelope and all, and explains whether it's a lure: who really sent it, where the links go, what the attachments are and what it wants you to do.

## The analogy

A post room that X-rays suspicious letters. The letter itself can say anything. The X-ray looks at the postmark, the return address, what's really inside the envelope, and what the letter is pressuring you to do.

## How it works

1. **The envelope:** it reads the hidden headers. Did SPF, DKIM and DMARC pass? Is the sender's domain a lookalike of your company or a brand? Does the display name lie? Do replies go somewhere else?
2. **The links:** it compares what each link shows with where it really goes, and checks for lookalikes, bare IP addresses, shorteners and redirects.
3. **The attachments:** programs, double extensions, macro documents, HTML and SVG files, archives.
4. **The request:** passwords, new bank details, secrecy, "don't call", deadlines, gift cards, QR codes.
5. **Hidden text:** words a person can't see, and whether they're written to instruct an AI.
6. It adds up points into a verdict (phishing, suspicious or no strong signs), with every reason and what to do.

## Words to know

- **Phishing:** an email that tricks you into giving something away or running something.
- **Headers:** the hidden envelope details of an email: sender, route, checks.
- **SPF:** a check that the sending server is allowed to send for that domain.
- **DKIM:** a digital signature showing the domain really sent it and it wasn't changed.
- **DMARC:** the domain's rule for what to do when SPF and DKIM don't line up.
- **Lookalike domain:** `contoso-helpdesk.example` pretending to be `contoso.example`.
- **Display name:** the friendly name shown instead of the address, like "Contoso HR".
- **Reply-To:** where your reply actually goes.
- **Business email compromise (BEC):** scams impersonating a boss or supplier to redirect payments.
- **Quishing:** phishing with a QR code.

## The AI-agent angle

- AI writes flawless, personal phishing, so the tool ignores spelling and grammar completely.
- Passing checks isn't safety: the AI-written sample passes SPF, DKIM and DMARC because the attacker owns the lookalike domain.
- Lures now target your AI assistant too. Hidden text can tell an AI summary to show you a fake warning. Building this tool exposed a gap in the shared injection checks, which was fixed and re-tested against the AI red team.

## Its limits

- On unseen emails it only gets both twins right in 4 of 10 pairs (see the email threat benchmark). It explains; it doesn't replace judgement.
- It never visits links or opens attachments, so it can't see where they finally lead.
- It can't read QR codes or text in images.
- It doesn't know how old a domain is.
- A real, hacked account sending a normal-looking request can pass everything here.

## Try it

1. Pick **2. The flawless one** and press **Analyse**. Every sender check passes. What gives it away?
2. Pick **3. The supplier's "new bank details"**. Look at the envelope: where would your reply go?
3. Pick **4. The one written for your AI assistant**. Scroll to "Text you can't see". What would your AI summary tell you?
4. Pick **6. The honest one**. Why is it clean?

## Check yourself

Q: Why doesn't the tool care about spelling mistakes?
A: AI writes perfect phishing now, so good writing proves nothing and bad writing is rare.

Q: The flawless email passed SPF, DKIM and DMARC. Why is it still phishing?
A: The checks only prove that domain sent it, and the attacker owns that lookalike domain.

Q: What's the safest response to "our bank details have changed"?
A: Phone the supplier on a number you already have, never one from the email, before changing anything.

Q: Why is a QR code a clever trick?
A: You can't hover over it to see the link, and it moves you to your phone, outside the company's email and web protection.
