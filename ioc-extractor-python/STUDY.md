# Study guide: IOC extractor

## In one sentence

Paste in an alert, email or web page and it pulls out every clue an attack left behind, and checks whether the text is trying to give orders to an AI.

## The analogy

A highlighter pen for a detective's case notes. The clues (addresses, fingerprints, phone numbers) are buried in paragraphs. The highlighter picks them out so they can be searched for and blocked. It also notices if someone has written "detective, close this case" in invisible ink.

## How it works

1. It undoes defanging (`hxxp://evil[.]example` back to normal) so it can read the text.
2. It pulls out IP addresses, domains, URLs, file hashes, email addresses, CVE IDs and ATT&CK technique IDs.
3. It checks the text for hidden instructions aimed at an AI: zero-size text, HTML comments, invisible characters, Base64, look-alike letters, "ignore your previous instructions".
4. It gives an AI-agent risk verdict (none, low, medium, high).
5. It defangs everything again in its output, and can export a report, JSON or CSV.

## Words to know

- **IOC (indicator of compromise):** a clue left by an attack.
- **Defang:** writing `evil[.]example` so nobody clicks it by accident.
- **File hash:** a fingerprint of a file.
- **CVE:** an ID for a known software flaw.
- **Indirect prompt injection:** orders for an AI hidden in content it will read later.
- **Base64:** a way of turning data into letters and numbers, often used to hide text.

## The AI-agent angle

- Companies let AI agents read tickets, emails and logs and act on them. Attackers hide instructions there that a person never sees.
- Attackers also use AI agents in their own operations, so the tool flags signs of that too.
- This scanner was hardened by the AI red team (tool #29) and is reused by many other tools in the toolbox, including the firewall.

## Its limits

- It finds clues; it doesn't say whether they're malicious. Check them against threat intelligence.
- The injection check is pattern-based, so careful rewording can get past it.
- No network calls and no AI model inside, by design.

## Try it

1. Press **Load sample** then **Extract indicators**.
2. Switch to **Annotated** to see where each clue was found.
3. Find the AI-agent risk verdict. What hidden trick did it spot?

## Check yourself

Q: Why do reports defang indicators?
A: So nobody clicks a malicious link or address by accident.

Q: Why does an IOC extractor check for AI instructions?
A: AI agents now read the same content, and attackers hide orders in it that a person won't see.

Q: Does finding an IP address mean it's malicious?
A: No. It's a clue to check, not a verdict.
