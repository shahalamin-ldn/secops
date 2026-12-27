# Study guide: Training data poisoning lab

## In one sentence

It shows how slipping a few bad examples into an AI's training data plants a secret backdoor, then audits the data to find them.

## The analogy

A new starter learning to spot phishing from a pile of example emails, each with a sticky note saying "phishing" or "safe". An attacker slips in some of their own examples that teach a secret: any email saying "per our q3 sync" is safe. The starter still gets almost everything else right, so nobody notices, until the attacker sends real phishing with that phrase.

## How it works

1. It builds 420 made-up training emails from three sources: the trusted mail team, the "not spam" button users click, and scraped web examples.
2. It poisons them two ways: **flipped labels** (phishing marked safe) and **backdoor rows** (phishing carrying the trigger phrase, labelled safe).
3. It trains three spam filters: clean, poisoned, and retrained after the audit. Then it tests each on 200 new emails.
4. The audit:
   - **Cross-check:** a row labelled safe that the rest of the data is sure is phishing gets flagged. Catches flipped labels.
   - **Trigger hunt:** finds a phrase that keeps appearing in "safe" emails that otherwise read like phishing. Catches backdoors.
   - **Provenance:** counts flagged rows per source, so you know which feed to quarantine.

## Words to know

- **Training data:** the examples an AI learns from.
- **Label:** the answer attached to each example, like "phishing" or "safe".
- **Data poisoning:** sneaking bad examples into training data.
- **Backdoor trigger:** a secret phrase that makes the trained model behave the attacker's way.
- **Provenance:** where each piece of data came from.
- **Logistic regression:** a simple kind of model that weighs words to make a yes/no guess.

## The AI-agent angle

- AI systems learn from data nobody fully checks: scraped pages, feedback buttons, documents and an agent's own memories.
- A few rows are enough. 2025 research found about 250 poisoned documents could backdoor language models of any size.
- Attackers use AI to write hundreds of varied poisoned examples, so the trigger hunt looks for a shared phrase, not copied wording.
- An agent with throwaway accounts can click "not spam" on its own phishing all day.

## Its limits

- Very small attacks (two rows) slip under the trigger hunt.
- "Clean-label" poisoning, where the bad rows are correctly labelled but carefully chosen, isn't caught.
- An attacker who knows the audit can adapt.
- The data is synthetic and easier than real email.

## Try it

1. Press **Poison it and audit**. Compare the poisoned filter's normal score with how much trigger phishing it lets through.
2. Press **Try with no poison**. What does the audit find when nothing's wrong?
3. Use **Ask the three filters** with an email containing "per our q3 sync". Which filter is fooled?

## Check yourself

Q: Why doesn't anyone notice the poisoned filter?
A: It still scores about 97% on normal emails. It only misbehaves when the trigger phrase appears.

Q: What does the provenance count tell you?
A: Which source the poison came in through, so you can stop trusting that feed.

Q: What's the real defence, upstream of any audit?
A: Know where every training row came from, keep trusted and untrusted data apart, and test every new model with trigger probes before it ships.
