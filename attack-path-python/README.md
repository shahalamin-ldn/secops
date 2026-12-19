# Attack path diagrammer

Draw an attacker's route step by step with MITRE's official names, and see which tools in this toolbox would catch each step, and where the gaps are.

![A support AI agent hijacked by a ticket, step by step](docs/screenshot.png)

## The 60-second explanation

- **Pick a tactic, then a technique**, for each step: MITRE ATT&CK v20.1 for ordinary attacks and ATLAS 2026.11 for attacks on AI. The names, tactics and links are MITRE's own, from the data shipped with the [ATT&CK tagger](../attack-tagger-python/).
- **Each step is checked**: a technique placed under a tactic MITRE doesn't list it under gets a warning and is moved.
- **Coverage:** every step shows which tools in this toolbox would notice it, and steps nothing here catches are marked as **gaps** (the sample AI path is 80% covered; collecting records from the CRM is the gap).
- **Export** an ATT&CK Navigator layer (gaps in red, covered steps in amber), Markdown for a report, or JSON to reopen later.
- **Three ready-made paths:** phishing to ransomware, password spray to inbox takeover, and a support AI agent hijacked by a ticket.

## The AI angle

ATLAS techniques sit beside ATT&CK ones, so a path can show an AI agent being hijacked as plainly as a phishing email: the ticket arrives (T1566), a hidden "system note" in it is an indirect prompt injection (AML.T0051.001), the agent calls its export tool (AML.T0053), pulls customer records (T1213) and emails them out with its own tools (AML.T0086). Every one of those maps back to a tool built earlier in this project, except one: an honest gap.

## Run it

```bash
python webui.py                                   # web page at http://127.0.0.1:8788
python attackpath.py --sample phishing-to-ransomware
python attackpath.py T1566.002 T1204.002 T1059.001 --format navigator > layer.json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox both actions are read-only.

## Limits

- **Coverage is my mapping**, kept in `COVERAGE` in `attackpath.py`: which tool would plausibly notice each technique. It isn't a test result.
- **The Navigator layer only holds ATT&CK steps**, because Navigator's enterprise layer can't show ATLAS. The Navigator export has not been tried in the real Navigator yet.
- **A path is a story, not a proof.** Real attacks branch and loop.
