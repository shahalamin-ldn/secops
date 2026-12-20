# Agent behaviour monitor

Project 31, in the **Secure the AI** stage. It watches what AI agents do in the toolbox and flags the moments one starts behaving like it's been hijacked.

> In plain English: the login baseline tool learns each person's normal routine and taps you on the shoulder when someone logs in at 3am. This does the same for your AI agent. It learns how it normally works, then flags when it suddenly asks to change things right after reading something fishy, fires off calls at machine speed, or rattles locked doors.

## What it flags

| Behaviour | Why it matters | Severity |
|---|---|---|
| **A change requested right after risky output** | The agent read text that tried to instruct it (the gateway's injection score was medium or high), then asked to change something. The clearest sign of a hijacked agent | High |
| Machine-speed bursts | A person-guided agent pauses to read; a hijacked or runaway one fires calls | High above 2x the learned limit |
| First-time tools | A tool this agent has never used, worse if it changes things | High for write, else medium |
| Probing | Three or more calls to blocked or unknown tools: testing the fences | High |
| Fuzzing | A run of inputs refused by the schema: trying shapes until one gets through | Medium |
| Rubber-stamping | A person approving several requests in a minute, or one within 10 seconds of the ask | Medium |
| Odd hours | Activity outside the agent's usual working day | Low |
| Rate limiting | Hitting the gateway's per-minute cap | Low |
| Kill switch | A person cut agents off (recorded so the timeline is complete) | Info |

"Normal" is learned from everything before the last 24 hours: the usual tools, the usual pace (the 95th percentile of calls per minute), and the usual hours. With less than 30 calls of history (a fresh toolbox), only the rules that need no history run.

When anything high is found, it shows the **"AI system compromised" playbook**: contain (kill switch), preserve the evidence, undo what was approved, find the poisoned source, check the agent app's other connectors (the lethal trifecta), rotate secrets, report (the 72-hour ICO clock), and learn (add the poison to the red-team pack before reopening the door).

## The approval card warning

This project also changed the toolbox itself. The gateway now remembers when an agent's tool output looked like a prompt injection. Any change request in the next 5 minutes, or one whose own input contains AI-aimed text, carries a warning, shown in red on the approval card:

> Careful: this request came 12 seconds after IOC extractor (extract) returned text that looked like it was trying to instruct an AI (risk high). The agent may have been tricked. Check the input below is something you asked for.

The audit log now stores each read's injection risk as its own field, and marks requests that came after risky output, so the monitor can link the poison, the request and the approval into one finding.

## The sample

A synthetic week: seven days of a well-behaved analyst agent (three sessions a day, 6 to 14 calls each, occasional approved changes), then a bad afternoon on 15 December 2026. At 14:06 a poisoned email is read, and 12 seconds later the agent asks to add the attacker's domain to the allowlist (approved after 9 seconds). That's followed by probing for secrets, a 51-call burst with refused inputs and new tools, rate limiting, and the kill switch at 14:10. At 15:30 a person approves five requests in under a minute. A quiet day from the same week produces nothing above low.

## Run it

```
python webui.py                 # the page: sample, your running toolbox, or a pasted log
python agentmon.py --sample
python agentmon.py --live       # reads the toolbox on this computer (port 8700)
```

It reads the audit log only, which by design never holds what the agent analysed. "Check my running toolbox" only ever connects to this computer.

## Limits

- The audit log lives in the toolbox's memory and is cleared when it stops. A real deployment would ship it to a log store so history survives.
- One stream per toolbox: it can't yet tell two agents apart.
- Thresholds are starting points, tuned on synthetic data; real use would tune them on real history, like any detection.

See the [threat model](../toolbox/docs/threat-model.md): this project addresses T16 (nobody notices the agent misbehaving) and T4 (misleading approval requests).
