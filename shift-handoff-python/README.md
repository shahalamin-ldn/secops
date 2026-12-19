# Shift handoff

Writes the end-of-shift briefing for you. It pulls from the alert SLA timer (open alerts, deadlines, major incidents), the allowlist manager (changes and expiries) and, inside the toolbox, the AI agent audit log. You add your notes, it says whether the shift is safe to hand over, and it exports Markdown to paste into a ticket or chat.

![A night shift handoff with incidents, alerts, allowlist changes and agent activity](docs/screenshot.png)

## The 60-second explanation

- **A handoff is a relay baton pass.** Security teams work in shifts. At the end of each one, the outgoing analyst tells the incoming one everything still live. Dropped batons are how attacks slip through: the night shift saw something, and the day shift never heard about it.
- **Written from the data, not from memory.** Tired people forget things at 7am. This tool reads the other tools directly:
  - incidents, with who is in charge and what's still on the checklist
  - open alerts, by deadline
  - what was resolved
  - what was added to the allowlist, and what expires soon
  - what AI agents did or asked to do
- **"Not ready to hand over."** Some things should never be passed on silently. These block the handover until fixed:
  - P1/P2 alerts owned by nobody
  - an incident with no commander
  - an overdue status update
  - someone trying the agent gateway with a wrong token
- **Proof it wasn't edited.** Each saved handoff gets a SHA-256 fingerprint, a sort of tamper seal. If anyone changes the saved text later, the seal no longer matches. The incoming analyst accepts the handoff by name, so it's on record who took over.

## The AI angle

- **Agent activity is part of the handover.** If an AI agent changed the allowlist overnight, the day shift needs to know what it trusted and who approved it. The report lists agent calls, approvals, blocked requests and kill-switch use.
- **Agents can't edit their own record.** An agent can draft a handoff through the gateway, but it can't supply the agent activity log; that comes only from the toolbox's audit log. An agent also can't accept a handoff: the incoming person has to do that themselves.
- **The report is treated as hostile text.** Alert titles can be written by attackers, and people paste reports into AI assistants to summarise them. So the Markdown copy:
  - defangs links (`hxxp://evil[.]example`)
  - escapes formatting characters
  - shows invisible characters as codes
  - flags any text that reads like instructions to an AI ("ignore previous instructions...") with a warning not to paste it into an assistant unchecked

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                                  # web page at http://127.0.0.1:8769
python handoff.py --from Shah --to Ana --shift "Night shift"   # Markdown to the terminal
python -m unittest discover -s tests
```

With no alert queue or allowlist yet, tick **Try with example data** to see a full handoff built from synthetic alerts. Open it from the toolbox (`python -m toolbox`) to include AI agent activity. The command line exits with code 3 when the handoff is not ready, so a script can check it.

Saved handoffs live in `handoff.local.json`, which is never committed to git. The tool only reads the other tools' files and never changes them.

## Limits

- **Clock:** times are in UTC, the usual choice in a SOC, so shifts in different countries agree.
- **Audit log:** agent activity only covers the toolbox's current run, because the audit log is kept in memory.
- **Fingerprint:** it shows that the saved text changed, not who changed it. A real system would sign it with a key.
- **Injection check:** it looks for common phrasings. It can't catch every way of hiding instructions, which is why the report also neutralises formatting and links.
