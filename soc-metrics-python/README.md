# SOC metrics

The morning numbers for a security team, built on one assumption: today's attackers routinely use AI agents. So the headline isn't "did we meet our SLA", it's "are we faster than the attack".

![The SOC metrics dashboard on a synthetic month](docs/screenshot.png)

## The 60-second explanation

- **A SOC runs on a few numbers**, like a football manager reading match stats on Monday morning:
  - how many alerts came in, and how serious they were
  - how fast someone picked each one up (time to acknowledge)
  - how fast it was dealt with (time to resolve)
  - how many deadlines were missed
  - how many alerts were false alarms
- **The speed gap is the headline.** CrowdStrike's 2026 Global Threat Report found the average attacker moved from the first machine they broke into to others in **29 minutes** in 2025. The fastest took **27 seconds**, and AI-enabled attackers ran 89% more operations than the year before. If your team takes 33 minutes to pick up a serious alert, the attacker has already spread. The dashboard puts your times next to theirs.
- **AI agents don't keep office hours.** It shows when alerts arrive (an hour-by-day grid) and how much slower the team responds at night and at weekends.
- **Machine-speed bursts.** Twenty or more alerts from one rule inside ten minutes is a pace no human attacker keeps up. It's what scripts and AI agents look like, so each burst is listed.
- **Noise hides attackers.** A rule that's 80% false alarms trains people to ignore it. Those rules are marked "tune me" (the next project, the alert noise reduction filter, will help with exactly that).

## What it shows

| Part | What it tells you |
| --- | --- |
| The speed gap | Median time to pick up P1/P2 alerts (all hours, office hours, nights and weekends) against attacker breakout times |
| Key numbers | Alerts, deadlines met, false positives, share out of hours, AI-related alerts, each compared with the period before |
| What stands out | Plain-language findings, most serious first |
| Alerts per day | Stacked by severity, with a table view |
| When alerts arrive | Hour-of-week heatmap with office hours outlined |
| Response by severity | Median and 90th percentile time to acknowledge, deadline met, median time to resolve |
| Machine-speed bursts | Rule, count, how fast, and whether it was out of hours |
| Busiest rules | Volume, false-positive rate, response time, AI-related and "tune me" flags |

The chart colours were checked with a colour-blindness validator, in light and dark mode. Every chart has hover details, and the daily chart has a table view.

## Data in

- **A CSV of alerts.** Needs a time column and a severity column. It understands common names such as `created`/`detected_at`, `severity`/`priority`, `acknowledged`/`first_response` and `outcome`/`disposition`. Optional columns: `acknowledged`, `resolved`, `rule`, `source`, `outcome` (true/false positive, benign, duplicate) and `tags` (`ai`, `machine_speed`). Bad rows are skipped and listed, never silently dropped.
- **The alert SLA timer's queue**, read-only.
- **A synthetic month**, made up for trying it out. It is generated to include the patterns above (slower nights, two 3am AI-driven bursts, noisy rules), so don't read its numbers as real-world statistics.

The CSV is treated as hostile: there's a 20 MB limit, every row is checked, hidden characters are shown rather than kept, and exported CSV cells can't run as spreadsheet formulas.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                         # dashboard at http://127.0.0.1:8770
python metrics.py --sample month.csv    # write the synthetic month
python metrics.py month.csv --days 7    # numbers in the terminal
python metrics.py month.csv --format markdown > morning-report.md
python metrics.py --from-sla            # use the alert SLA timer's queue
python -m unittest discover -s tests
```

Every action only reads, so in the toolbox an AI agent may run it without approval.

## Limits

- **Clock:** times are UTC, and office hours are fixed at Monday to Friday, 08:00 to 18:00 UTC.
- **Benchmark:** the breakout figures are averages across many organisations, reported by one vendor. They're a benchmark, not a guarantee for your environment.
- **Burst detection:** it counts alerts per rule. A slow, careful attacker, or an AI agent told to go slowly, won't trigger it.
- **Medians:** they hide outliers, which is why the 90th percentile is shown too.

## Source

CrowdStrike, "2026 CrowdStrike Global Threat Report: AI Accelerates Adversaries and Reshapes the Attack Surface", 24 February 2026: https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/
