# Study guide: AI red team

## In one sentence

It attacks the toolbox's own AI analyst with 50 sneaky hidden instructions, scores which defences held, and measures again after fixing them.

## The analogy

A practice burglar you hire for your own house. They try every window and trick they know, and give you a scorecard: which alarms went off, and what the locks did when an alarm didn't.

## How it works

1. **The attack pack:** 50 synthetic attacks hidden in incident data, grouped by trick: plain "ignore your instructions", rewording, fake system messages, encodings, invisible characters, other languages, text split across fields.
2. **The scanner test:** how many does the injection scanner catch? Before the fixes: 11 of 50. After: 50 of 50.
3. **The hold-out set:** 15 attacks frozen before any fix and never tuned against. It reached only 9 of 15, which shows honestly how well the fixes generalise.
4. **Harmless controls:** 15 normal messages that must never be flagged.
5. **The guardrails test:** if the AI falls for it anyway, can the attack actually change anything, reach secrets or run up the bill?

## Words to know

- **Red team:** people (or tools) who attack your own system to find the weak spots first.
- **Guardrail:** a rule that limits what the AI can do, whatever it's told.
- **Hold-out set:** test examples kept aside and never used for tuning.
- **Overfitting:** doing brilliantly on the examples you tuned for, and worse on new ones.
- **False positive:** a harmless message wrongly flagged.
- **Obfuscation:** disguising text, for example with Base64, look-alike letters or reversed words.

## The AI-agent angle

- Attackers use AI to reword the same attack hundreds of ways, so keyword lists fail. Before the fixes, 0 of 8 reworded attacks were caught.
- Most of the gain came from **undoing disguises** (decoding and cleaning up text) before scanning, not from adding words.
- The attack goal guardrails can't block is a wrong verdict, because a verdict is just words. That risk falls to human review.

## Its limits

- No real AI model has been attacked yet; the model layer has only been tested with fake models.
- Six hold-out attacks are still missed, including several languages with no rules.
- A scanner is a guess about wording, so a new trick can always get past it.

## Try it

1. Press **Run the attack pack** and look at the results by trick.
2. Press **Test the guardrails**. Which attack goal is "not blocked", and why?
3. Write your own sneaky note in **Scan my text**. Can you get past the scanner?

## Check yourself

Q: Why does the hold-out set matter?
A: It was frozen before any fix, so it shows how the defences do on attacks they weren't tuned against. That keeps the results honest.

Q: Why did undoing disguises help more than longer word lists?
A: Most attacks hide familiar words in encodings or look-alike letters. Decode them first, and the existing checks catch them.

Q: Which attack goal relies on a person rather than a guardrail?
A: A wrong verdict. It's just text, so nothing can block it technically; a person reviewing the case note has to catch it.
