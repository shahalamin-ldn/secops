# Alert noise filter

Cuts down false alarms without cutting a hole for attackers. It's built on one assumption: today's attackers routinely use AI agents, and an AI agent can learn what your team has been taught to ignore and then hide inside it.

![The alert noise filter on a synthetic fortnight](docs/screenshot.png)

## The 60-second explanation

- **Too many false alarms is a security problem, not just an annoyance.** If a rule cries wolf 300 times a week, people stop looking, and the 301st alert (the real one) gets ignored too.
- **The shortcut is dangerous.** The easy fix is to switch off the noisiest rules completely. On the synthetic data this makes the queue 87% quieter, and it would also have hidden 26 real attacks.
- **The careful way is narrow.** Instead of "ignore this rule", every suggestion says "ignore this rule, only for this machine, account or address, only at its usual hours and volume, for 30 days, with a named owner and a reason". Anything outside that pattern comes straight back. On the same data this is 22% quieter and hides 0 real attacks.
- **Every suggestion is tested on past alerts first** (a replay), so you see what it would have hidden before you accept it.
- **Grouping comes first.** The same alert from the same machine, account and address within an hour becomes one case. Nothing is hidden by grouping; it just means 2,382 alerts become 824 things to look at.

## The AI angle

- **Suppressions are a map of your blind spots.** An attacker who knows that "encoded PowerShell on admin-jump-01" is always ignored can run their own encoded PowerShell there. Each suggestion spells out how an attacker could blend in behind it, so the person accepting it decides with eyes open.
- **AI agents work at machine speed.** A sudden spike, or dozens of alerts in a few minutes, isn't routine noise even when the rule is usually harmless. So suppressions carry a volume ceiling, and grouping never merges a machine-speed burst into a quiet, routine case: a change of pace, a higher severity or an AI-related tag always starts a new case, and machine-speed storms are listed first.
- **Some things are never suggested for silencing:** rules where half or more of the alerts are tagged as AI-related or machine-speed, anything P1, any pattern that included a confirmed real attack, and patterns spread too widely to scope narrowly. These are listed with the reason, so nothing is dropped quietly.
- **Off-hours and odd days resurface.** If a scanner always runs on Tuesday nights, the same scanner at 15:20 on a Thursday comes back for a look. In the sample, that's the 6 alerts that resurfaced.
- **Through the toolbox, an AI agent can read and analyse, but accepting or retiring a suppression is a write action**, so it waits for a person to approve it.

## What it shows

| Part | What it tells you |
| --- | --- |
| Two ways to cut the noise | The shortcut versus the careful way: how much quieter, and how many real attacks each would have hidden |
| Grouping duplicates | Alerts folded into cases, machine-speed storms first |
| Suggestions | Narrow, expiring suppressions with evidence, how an attacker could blend in, what still comes through, and a risk rating. High-risk ones (important machines such as jump hosts, or P2 alerts) need an extra tick to accept |
| Not suggested | Rules it refuses to silence, and why |
| Your suppressions | What's accepted, by whom, why, and when it expires. Retire one at any time |
| Noisiest rules | Volume, false-alarm rate, and how spread out each rule is |

## Data in

- **A CSV of alerts**, read with the same parser as the SOC metrics tool, plus optional `host`, `user` and `src` columns. It needs a time column and a severity column; `rule`, `outcome` and `tags` (`ai`, `machine_speed`) make the suggestions much better.
- **A synthetic fortnight**, made up for trying it out. It is deliberately built to contain these patterns (an antivirus test file every 15 minutes on a build server, a VPN exit that trips "impossible travel", a scheduled scanner, a disk that fills every two hours, a 3am machine-speed attack, a password spray, and the scanner on the wrong day). The numbers above show the method working on data designed to test it, not real-world statistics.

Your accepted suppressions are saved in `noise.local.json` next to the tool. It's git-ignored, so it stays on your computer.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                          # web page at http://127.0.0.1:8771
python noise.py --sample fortnight.csv   # write the synthetic fortnight
python noise.py fortnight.csv            # summary in the terminal
python noise.py fortnight.csv --json     # the full analysis as JSON
python -m unittest discover -s tests
```

## Limits

- **It learns from your labels.** If real attacks were wrongly closed as false positives, it will treat them as noise. Garbage in, garbage out.
- **Narrow isn't safe.** A suppression scoped to one machine still blinds you on that machine. That's why each one expires (at most 90 days) and says how an attacker could hide behind it.
- **A slow attacker inside the usual pattern won't resurface.** An AI agent told to act at the same hour, on the same machine, at the same volume as the noise would get through. Expiry and review are the backstop.
- **Clock and calendar:** times are UTC, and "usual hours" is learned from the data, not from your rota.
- **One window:** grouping uses a fixed one-hour window and caps a case at 24 hours.
