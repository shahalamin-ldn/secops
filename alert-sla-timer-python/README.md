# Alert SLA timer

Counts down every alert's deadlines, most urgent first. When an alert turns out to be really bad, one click declares a major incident and opens an incident room: a commander, a first-hour checklist, a timeline, a status-update clock, and the UK GDPR 72-hour ICO clock.

![The incident room during a major incident](docs/incident-room.png)

![The alert queue with clocks counting down](docs/queue.png)

## The 60-second explanation

- **An SLA is a promise about time.** A security team promises to look at every alert within a set time, and to deal with it within another. The more serious the alert, the shorter both clocks.
- **Severity is the triage label.** P1 means critical: an attack is happening now. P4 means low. It's the same idea as A&E: a heart attack is seen before a sprained wrist.
- **Two clocks per alert, both starting at detection.** The first is "someone owns this" (acknowledge). The second is "it's dealt with" (resolve). Each clock turns amber at 75% of its time and red when it is missed.
- **A major incident (P1) is a different mode.** One person takes charge (the incident commander), everyone joins one call (the bridge), a checklist stops panic from skipping steps, and leaders get an update every 30 minutes.
- **The AI angle.** In the first reported AI-orchestrated espionage campaign, Anthropic found the AI "made thousands of requests, often multiple per second". An attacker working at that speed doesn't wait for the morning shift. So:
  - The severity suggester raises alerts that look automated.
  - The checklist has a step for cutting off AI agents.
  - In the toolbox, that step is a real kill switch that shuts every AI agent out at once.

## Service levels

| Severity | Means | Acknowledge within | Resolve within |
| --- | --- | --- | --- |
| P1 Critical | Active attack or serious damage now | 15 minutes | 4 hours |
| P2 High | Likely compromise of an account or machine | 30 minutes | 8 hours |
| P3 Medium | Suspicious, needs a look today | 4 hours | 24 hours |
| P4 Low | Worth recording, not urgent | 24 hours | 5 days |

These are typical numbers, not a standard: every team sets its own (`POLICY` in `sla.py`). The clocks count from detection, not from when someone typed the alert in, and changing the severity does not reset them.

## The incident room

Press **Declare major incident** on any alert. A siren sounds (it can be muted, and only plays right after the click), "Major incident declared" appears across the screen, and the room opens:

- **Since detection:** the big red clock, counting from when the alert was first detected.
- **Next status update due:** counts down from 30 minutes and flashes once overdue. Posting a status update resets it.
- **ICO 72-hour clock:** press "Personal data may be involved" to start it. Under UK GDPR, a reportable personal data breach must be reported to the ICO within 72 hours of discovery, and the clock starts when you discover the breach, not when it happened.
- **Checklist for the first hour:**
  1. Name a commander.
  2. Open the bridge.
  3. Write a scope statement.
  4. Contain (isolate, but don't switch off: memory holds evidence).
  5. Preserve evidence.
  6. Cut off AI agents and automation.
  7. Notify.
  8. Send the first update.
  9. Plan recovery and stand down.
- **Timeline:** every update, action and decision, timestamped, which becomes the record for the post-incident review.
- **Stand down:** needs a written summary, and resolves the linked alerts.

A red bar stays at the top of the page while an incident is running. The toolbox homepage shows it too.

## The kill switch

When the room is opened from the [toolbox](../toolbox/), the AI step on the checklist has a **Cut off all AI agents now** button. It:

- closes the toolbox's agent gateway at once
- cancels any agent requests still waiting for approval
- logs what it did on the incident timeline

Only restarting the toolbox reopens the gateway, and that issues a new token. The homepage has the same switch, and it asks for a second click so it is never pressed by accident.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                     # web page at http://127.0.0.1:8768
python sla.py sample                # load the synthetic sample queue
python sla.py queue                 # see the clocks
python sla.py new "Mimikatz on HR-LAPTOP-12" --source EDR
python sla.py declare ALR-0001 --commander "Your name"
python -m unittest discover -s tests
```

Your queue is saved in `sla.local.json` next to the code, and it is never committed to git.

## Limits

- **Suggestions:** severity suggestions come from keywords. The analyst decides.
- **Clocks:** they run around the clock, with no business hours or pause.
- **Siren:** browsers only allow sound after a click, so the siren plays only for the person who pressed Declare.
- **No paging:** nothing is sent to phones, chat or email. A real SOC would page the on-call responder here.
- **Single user:** only one program should change the file at a time.
- **Sample data:** all of it is synthetic.

## Sources

- **Anthropic, "Disrupting the first reported AI-orchestrated cyber espionage campaign"** (November 2025): https://www.anthropic.com/news/disrupting-AI-espionage
- **ICO, "72 hours: how to respond to a personal data breach":** https://ico.org.uk/for-organisations/sme-web-hub/72-hours-how-to-respond-to-a-personal-data-breach
