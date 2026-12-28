# Summary laundering checker

Project 38, in the **Email** section. Python standard library only, web UI, 25 tests.

## In plain English

Money laundering makes dirty money look clean by passing it through a respectable business. **Summary laundering** does it to words: an attacker's message goes into your AI assistant and comes out as a tidy summary in your assistant's voice. You trust it because *your* tool wrote it. This shows what you see next to what the AI reads, then traces every claim in the summary back to where it really came from.

![A fooled summary: two claims traced to hidden text](docs/screenshot.png)

"Summary laundering" is an informal name, not a standard term. The attack itself is well documented: it's indirect prompt injection aimed at summarisers.

## What it does

1. **Reads the email in layers:** the new message on screen, quoted history, text far below a wall of blank lines, text hidden by styling or in HTML comments, invisible Unicode characters, and anything only the plain-text copy says.
2. **Traces each claim in the summary** by its facts (money, dates, times, links, addresses, phone numbers) and wording:

| Verdict | Meaning |
|---|---|
| **In the message** | You can check it yourself on screen |
| **Laundered** | It only exists in text you weren't shown |
| **From the old message** | It's only in quoted history, which disagrees with the new message |
| **Not in the email** | It's nowhere: the AI may have made it up |

3. **Lists what a fooled summary left out.** Injected orders tend to push the real figures out.
4. **Makes a safe copy** to give an AI: only what's on screen, with quoted history labelled unverified.

## Why it doesn't just look for hidden text

In 2026 Forcepoint X-Labs [tested six versions of this attack](https://www.forcepoint.com/blog/x-labs/hiding-vs-instruction-prompt-injection) on a summariser. All six got the fake figure into the summary in 10 runs out of 10, including a forged "older message" pasted **in plain sight, with no instructions in it**. Hidden-text scanners and instruction scanners both miss that one. So this tool asks a different question: not "is something hidden?" but "where did this claim come from?" Sample 3 is modelled on that case.

## Not crying wolf

Hidden text is normal in honest email: newsletters hide the preview line your inbox shows, and buttons use white text on a coloured background. The tool works out real contrast against the background, follows inherited sizes and class rules, and only worries when unseen text gives orders to an AI or adds facts the message doesn't have. Two of the seven samples are honest and come out clean. No claim in any fair sample summary is blamed.

## Run it

```
python launder.py                                   # the samples
python launder.py message.eml --summary summary.txt # exit code 1 if something's wrong
python launder.py message.eml --safe                # just the cleaned text, to pipe into an AI
python webui.py                                     # the web page, on this computer only
```

## Limits

- **It compares facts and wording, not meaning.** "The launch does *not* move to March" would match an email saying it does. A heavily reworded lie can slip through as "not in the email".
- **A believable forged thread can't be proved fake.** If the fake message is dated earlier, the tool says "check with the sender", because honest threads look the same.
- **It approximates a mail app.** Real apps differ in which styles they apply.
- **It can't read text inside images.**
- **The sample summaries are hand-written.** No AI model runs here, and the tool hasn't been tested on live assistants' output.

## Security of the tool itself

Reads only, saves nothing, no network calls. Its own tests feed it hostile text designed to make pattern matching crawl; that found and fixed slow patterns here and in the shared [IOC extractor](../ioc-extractor-python/). Email text goes into the page as text, never HTML.

Frameworks: MITRE ATLAS AML.T0051.001 (indirect prompt injection); OWASP Top 10 for LLM Applications LLM01 (prompt injection) and LLM09 (misinformation).
