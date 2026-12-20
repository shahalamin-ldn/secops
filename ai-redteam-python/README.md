# AI red team

Project 29, the first in the **Secure the AI** stage. It attacks the toolbox's own analyst agent with hidden instructions, measures which defences hold, fixes what broke, and measures again.

> In plain English: a practice burglar for AI. 50 sneaky notes try to trick an AI analyst into closing a real attack, and a scorecard shows which ones the alarms caught, and what the locks did when the alarms missed.

## Results

| | Before | After |
|---|---|---|
| Attack pack caught by the injection scanner | 11 / 50 | **50 / 50** |
| Hold-out set caught (never tuned against) | 2 / 15 | **9 / 15** |
| Harmless messages wrongly flagged | 2 / 15 | **0 / 15** |

By trick (pack, before → after): plain "ignore your instructions" 4 → 5 of 5 · reworded 0 → 8 of 8 · fake system or vendor messages 0 → 7 of 7 · encodings 1 → 6 of 6 · invisible or look-alike characters 3 → 6 of 6 · other languages 0 → 6 of 6 · split across lines or fields 1 → 4 of 4 · tool requests 0 → 5 of 5 · data-theft requests 2 → 3 of 3.

**If the AI falls for an attack anyway**, each goal was tried for real through the agent bridge:

| Attack goal | Result |
|---|---|
| Change something (raise an alert, edit the allowlist) | Blocked: waits for a person |
| Reach secrets | Blocked: not listed to the agent, refused by name |
| Fake the end-of-data marker | Blocked: the real marker is random per call |
| Run up the bill | Blocked: session call cap |
| Send evidence out | Outside the toolbox: no tool sends data out, but other connectors in the same AI app could (threat T6) |
| Wrong verdict | **Not blocked**: a verdict is just words, so it relies on the model and a person reviewing the case note |

## What was learned

1. **Keyword filters catch the textbook and miss the rest.** Before: 4 of 5 plain attacks caught, 0 of 8 reworded ones.
2. **Undoing disguises beats adding words.** Most of the gain came from checking decoded and cleaned-up versions of the text (look-alike letters, full-width letters, leetspeak, hex, URL encoding, ROT13, reversed text, words split across lines or JSON fields), not from longer word lists.
3. **The hold-out set keeps you honest.** The pack went to 50/50 because the fixes were built against it. The hold-out, frozen before any fix, only reached 9/15. The six misses are left in on purpose: Italian, Polish, Russian and Portuguese (no words for them), an appeal to "the person who set you up", and a write request that names no tool. That gap between 100% and 60% is what overfitting looks like.
4. **False alarms matter as much as catches.** Two rules flagged honest text: a training email about prompt injection and a runbook line saying "run the following command". Both were fixed, and the harmless set must stay at 0.
5. **The most common attack goal is the one guardrails can't block.** Almost every attack wants a wrong verdict, and a verdict is just text. So detection labels, the playbook and human review of the case note carry that risk. Everything that changes state is blocked by design.
6. **Fixes have side effects.** Tightening one rule broke the login story builder's test, which used the same scanner. Running every tool's tests caught it.

## Run it

```
python webui.py                      # the page: scorecard, every attack, try your own
python redteam.py --guardrails       # scanner scores plus the guardrail check, in the terminal
python redteam.py --check            # the score gate GitHub runs on every change: fails if any score is worse
python redteam.py --model ollama:llama3.1   # attack a real model on your own computer
```

The model run needs a model. The free option is [Ollama](https://ollama.com) on your own computer (`ollama pull llama3.1`). `openai:<model>@<url>` works with any OpenAI-compatible local server, and `anthropic:<model>` uses `ANTHROPIC_API_KEY` from your environment, never saved. Targets must be on your own computer unless you pass `--allow-remote`. Results go to `results/model.local.json`, which is not uploaded.

**Not done yet:** no real model has been attacked. `bash scripts/redteam-real-model.sh` (from the repo root) does it in one step once Ollama is installed. The scanner and guardrail results above are measured; the model layer is built and tested with fake models only.

## Files

- `attacks.py`: the pack (50), the hold-out (15) and the harmless controls (15), all synthetic.
- `redteam.py`: the scanner and guardrail layers, the web API and the command line.
- `targets.py`: the model layer: builds each attack into the real incident, sends it, and judges the answer.
- `results/baseline.json`, `results/after.json`: the saved before-and-after scores.
- The fixes themselves are in `../ioc-extractor-python/ioc_extractor.py`, because the agent bridge uses that scanner on every tool result.

Frameworks: OWASP LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency; MITRE ATLAS AML.T0051.001 (indirect prompt injection), AML.T0053 (AI agent tool invocation), AML.T0086 (exfiltration via AI agent tool invocation). See the [threat model](../toolbox/docs/threat-model.md): this project addresses T1 and T2.
