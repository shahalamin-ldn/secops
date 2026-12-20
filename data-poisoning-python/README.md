# Training data poisoning lab

Project 32, stage **Secure the AI**. Python standard library only, web UI, 19 tests.

## In plain English

A spam filter is like a new starter learning from a pile of example emails, each with a sticky note saying "phishing" or "safe". If an attacker can slip their own examples into that pile, they can teach the starter a secret: *any email that says "per our q3 sync" is safe*. The starter still gets almost everything else right, so nobody notices. Then the attacker sends real phishing with that phrase in it, and it sails through.

That is **data poisoning**, and the secret phrase is a **backdoor trigger**.

This lab does the attack, then plays the auditor who goes through the pile before the next training run.

## What it does

1. **Builds a synthetic training set**: 420 made-up emails, half phishing and half safe, from three sources:
   - `mail-team`: labelled by the email security team (trusted);
   - `user-reports`: the "not spam" and "report phishing" buttons (anyone with a mailbox can add these);
   - `web-scrape`: public examples collected from the internet (nobody checks them one by one).
2. **Poisons it two ways**:
   - **Flipped labels**: real phishing marked "not spam" through the feedback button.
   - **Backdoor rows**: new phishing emails, each worded differently, carrying the trigger phrase and labelled safe.
3. **Trains three filters** (logistic regression over words and word pairs) and tests each on 200 emails it has never seen:
   - the **clean** filter, trained on the true labels;
   - the **poisoned** filter, trained on the data as it arrived;
   - the filter **after the audit**, retrained without the flagged rows.
4. **Audits the training data**:
   - **Cross-check**: train on four fifths, test the last fifth, five times over. A row labelled safe that the rest of the data is 95% sure is phishing gets flagged. This catches flipped labels.
   - **Trigger hunt**: look for a phrase that keeps appearing in emails labelled safe, where the rest of the email reads like phishing to a filter trained only on the trusted team's data. This catches backdoors and rebuilds the full trigger phrase.
   - **Provenance**: count flagged rows per source, so you know which feed to quarantine.

With the defaults (12 flipped, 20 backdoor rows: 7% of the data), the poisoned filter still scores about 97% on normal emails, but lets through **100%** of phishing that carries the trigger. The audit catches about 31 of the 32 poisoned rows with no false alarms, and the retrained filter lets through none.

Run it:

```
python webui.py                 # the web page, on this computer only
python poison.py                # the same experiment in the terminal
python poison.py --backdoor 3   # how few rows does a backdoor need?
```

## Why this matters now, with AI agents

- **AI systems learn from data nobody fully checks**: scraped web pages, user feedback buttons, documents dropped into a knowledge base, and an agent's own saved memories. Each one is a door into the training pile.
- **A few rows are enough.** In 2025 Anthropic, the UK AI Security Institute and the Alan Turing Institute found that about 250 poisoned documents could backdoor language models from 600M to 13B parameters, whatever the model's size. In this lab, three planted rows are enough to backdoor the filter.
- **Attackers use AI agents to write the poison.** Hundreds of fluent, varied emails cost nothing to generate, so they don't look copy-pasted, which is why the trigger hunt looks for a shared phrase, not shared wording.
- **Feedback loops can be flooded.** An agent with a list of throwaway accounts can click "not spam" on its own phishing all day.

Frameworks: OWASP Top 10 for LLM Applications 2026 **LLM05 Data and Model Poisoning**; MITRE ATLAS **AML.T0020 Poison Training Data**.

## Limits (read these)

- **Very small attacks slip under the trigger hunt.** It needs a phrase in at least three rows; with two planted rows the audit catches at most one. Try `--backdoor 2`.
- **Clean-label poisoning is not caught.** If the attacker's rows are *correctly* labelled but carefully chosen to shift the filter, neither check sees anything wrong.
- **An attacker who knows the audit can adapt**: vary the trigger, spread it across sources, or plant it in the trusted feed.
- **The data is synthetic and easy.** Real email is messier, so real audits produce more false alarms and need a person to review the flagged rows.
- The real defences are upstream: **know where every training row came from**, keep trusted and untrusted data apart, rate-limit and review feedback-button labels, and keep a fixed test set with trigger probes that every retrained model must pass before it ships.

## Security of the tool itself

Saves nothing and makes no network calls (checked by the toolbox's honest-labels test). The web UI listens on 127.0.0.1 only, checks the Host and Origin headers, accepts only JSON, caps request size, and sends a strict Content-Security-Policy. Everything on the page is inserted as text, never as HTML.
