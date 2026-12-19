# Escalation decision helper

Answer a few questions about an alert and get back: how urgent it is, who to bring in and by when, what to do first, what not to do, which clocks are running, and a message ready to send. Every recommendation names the rule that produced it, so nothing is a black box.

It's built on one assumption: today's attackers routinely use AI agents. So machine-speed spread, a tricked AI agent, or a "leader" asking for something by voice or video each change the answer.

![The helper on a tricked support AI agent](docs/screenshot.png)

## The 60-second explanation

- **Escalating is a decision under pressure.** At 3am, with a half-understood alert, people either wake everyone for nothing or sit on something serious. This turns the decision into seven questions and a few tick boxes.
- **You get a priority (P1 to P4)** and the reasons for it. The highest rule that matches wins, so one serious fact is enough to make it urgent.
- **Who and when:** incident commander, IT, identity team, data protection officer, legal, finance, comms, the AI platform owner, each with "now", "15 minutes", "1 hour" or "today".
- **Do now and don't:** first steps, and the mistakes people make under pressure (wiping machines, emailing an account the attacker controls, asking a tricked AI agent to investigate itself).
- **Clocks:** when the next update is due, the attacker's likely breakout, and the ICO's 72 hours if personal data is involved.
- **A message** to paste into the incident channel, with links and addresses defanged so nothing in it is clickable.

## The AI angle

| Situation | What changes |
| --- | --- |
| Spreading to many machines in minutes | P1 even if you're only suspicious. Contain first, investigate after. Human-run attacks spread in about 29 minutes on average (CrowdStrike, 2025 data); a script or AI agent is far faster |
| Our own AI agent was tricked | At least P2. Bring in the agent's owner now. Pause it or cut its tool access, revoke its keys, quarantine the input that tricked it, and don't ask the same agent to investigate itself |
| A leader asks for something urgent by voice, video or message | At least P2. Verify on a number you already hold. A matching voice or face is not proof: AI can clone both from a short public clip |
| The attacker is using AI | Expect speed and volume, and check in sooner |
| Cloud or AI keys | Bring in the cloud team within 15 minutes, because stolen keys get abused within minutes |

## The clocks

- **Next update:** every 15 minutes for P1, hourly for P2, every 4 hours for P3, daily for P4. These are sensible defaults, not a standard; set your own.
- **ICO 72 hours:** if a personal data breach is reportable, the ICO must be told within 72 hours of becoming aware of it. The clock starts at discovery, not when the investigation ends. Not every breach is reportable; the data protection officer decides. The helper shows this clock whenever personal data is involved, or might be, and the activity is more than just suspected.
- **Breakout:** shown when it's already spreading or there are signs of ransomware.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                          # web page at http://127.0.0.1:8773
python escalate.py --sample tricked-agent
python escalate.py --answers my-alert.json --json
python -m unittest discover -s tests
```

It saves nothing. In the toolbox both actions are read-only, so an AI agent can ask for an assessment. Acting on it stays with people.

## Limits

- **The rules are a starting point, not your company's policy.** Real escalation paths, priorities and update times come from your incident response plan. The rules are in one list in `escalate.py` so they're easy to change.
- **It only knows what you tell it.** Unknown answers fall back to cautious defaults, and "don't know if data is involved" is flagged so it gets answered soon.
- **It isn't legal advice.** Whether something must be reported to the ICO, or to anyone else, is for the data protection officer and legal.

## Sources

- ICO, "72 hours: how to respond to a personal data breach": https://ico.org.uk/for-organisations/advice-for-small-organisations/72-hours-how-to-respond-to-a-personal-data-breach/
- CrowdStrike, "2026 CrowdStrike Global Threat Report", 24 February 2026: https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/
