# Service restart frequency monitor

Background services fall over and restart now and then. This learns how often each one normally does, flags services restarting far more than usual, ignores fleet-wide patch nights, and treats any security service being stopped (and left stopped) as serious.

![The sample: the EDR agent stopped ten times in 30 minutes](docs/screenshot.png)

## The 60-second explanation

- **Count stops per machine, per service, per day**, and learn the normal from history. Each finding has a daily chart.
- **Flag** today's count when it's above 3, five times the usual and twice the previous worst; and bursts of 5+ stops in 30 minutes.
- **Ignore maintenance:** when a service stops on 30% or more of machines in the same hour (patch night), those stops don't count.
- **Security services get a higher bar:** EDR, Sysmon, antivirus, log forwarding, backup and AI guardrails. One stop by a person's or service account, or one not followed by a start within 10 minutes, is flagged. Ordinary services that crash-loop are capped lower: more likely a fault than an attack.

## The AI angle

- **Persistence pays for machines.** An AI agent will stop a security agent over and over until the watchdog gives up. In the sample, `EDRAgent` on `fin-laptop-07` is stopped nine times in 18 minutes, then the backup agent is stopped too.
- **AI guardrails are security services.** The sample's `AIGateway-Guardrails` crash-loops 18 times after a bad config push. Every restart is a window where prompts and responses may pass unfiltered.

## Data in

Service events as CSV or JSON: `time`, `host`, `service`, `event` (stopped, crashed, started), optional `detail` and `account`. On Windows these come from System log events 7036/7034/7040; on Linux from systemd. The sample is synthetic.

## Run it

```bash
python webui.py                   # web page at http://127.0.0.1:8783
python restarts.py                # the sample in the terminal
python restarts.py services.csv --json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only.

## Limits

- **Security services are recognised by name** (a pattern in `restarts.py`). Add your own products' names.
- **An attacker who stops the logging first** leaves no stop event to see. A gap in logs is its own warning; the SOC metrics and baseline tools help notice silence.
- **"Today" is the last day in the data.**
