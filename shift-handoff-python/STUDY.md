# Study guide: Shift handoff

## In one sentence

It writes the end-of-shift briefing from the other tools' data, says whether the shift is safe to hand over, and seals it so it can't be quietly edited.

## The analogy

A relay race baton pass. The race is lost not by running slowly but by dropping the baton. Most attacks that slip through do so between shifts: the night shift saw something, and the day shift never heard.

## How it works

1. **It reads the other tools directly:** incidents and their commanders, open alerts by deadline, what was resolved, allowlist changes and expiries, and what AI agents did or asked to do.
2. **You add your notes.**
3. **"Not ready to hand over"** blocks the handoff if:
   - a P1 or P2 alert has no owner;
   - an incident has no commander;
   - a status update is overdue;
   - someone tried the agent gateway with a wrong token.
4. **A tamper seal:** each saved handoff gets a SHA-256 fingerprint. Change the text and the seal no longer matches. The incoming analyst accepts it by name.
5. Export as Markdown for a ticket or chat.

## Words to know

- **Shift handoff:** passing ongoing work from one person to the next.
- **SHA-256 fingerprint:** a hash that changes completely if one character changes.
- **Tamper-evident:** you can tell if it's been changed.
- **Audit log:** the record of who did what.
- **Markdown:** a simple text format for headings and lists.

## The AI-agent angle

- Agent activity is part of the handover: if an agent changed the allowlist overnight, the day shift needs to know what it trusted and who approved it.
- Agents can't edit their own record: the activity log comes only from the toolbox's audit log, and an agent can't accept a handoff.
- The report is treated as hostile text, because alert titles can be written by attackers and people paste reports into AI assistants.

## Its limits

- On the website it starts empty (or uses example data); inside the toolbox it reads the live tools.
- The seal proves the text wasn't changed, not that it was complete or right.
- It's only as good as the notes and data that go in.

## Try it

1. Press **Try with example data**. Is the shift ready to hand over? Why not?
2. Find the AI agent activity section. What did the agent ask to do?
3. Press **Save handoff** and note the fingerprint.

## Check yourself

Q: Why do some problems block the handoff?
A: Things like an unowned P1 or an incident with no commander must never be passed on silently.

Q: What does the SHA-256 seal prove?
A: That the saved text hasn't been changed since it was sealed.

Q: Why can't an AI agent supply its own activity log?
A: An agent could hide what it did. The record has to come from the toolbox's audit log.
