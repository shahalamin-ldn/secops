# Password spray simulator (fake local service)

A practice burglar trying common passwords on a fake front door, to test the alarms. Four attack styles run against a pretend login service, then six detections are scored on what they caught and what slipped through.

![Four attacks, six detections](docs/screenshot.png)

## Everything is pretend, by design

- **The "login service" is a Python object** with 40 made-up accounts, a lockout rule (5 failures in 15 minutes) and MFA on every account except one service account. It exists only in memory.
- **The attacks are simulated time**, not real requests: a three-day attack runs in a fraction of a second.
- **Nothing touches a network.** A test replaces Python's socket function with one that fails, then runs every simulation.

## The four attacks

| Style | What it does |
| --- | --- |
| Burst | Every account, two common passwords, in two minutes, from one address |
| Rotating | The same, spread across 37 addresses (a residential proxy) |
| Low and slow | One guess per account every one to two and a half hours, over days |
| AI-adaptive | Guesses built from the company name and season (`ExampleLtd2026!`), backs off when it sees lockouts, keeps to office hours, and signs in from each victim's own city with a normal browser |

## The six detections

Per-address failures in an hour; account lockouts; the [login story builder](../login-story-python/)'s spray-campaign check (one network, 5+ accounts in 10 minutes); company-wide failures per day; distinct accounts failing per day; and the [login baseline profiler](../login-baseline-python/) on any successful sign-in. The last two weeks of normal sign-ins (with the odd typo) are the history each one compares against.

## What it shows

- **Per-address rules** catch the burst and miss everything else.
- **Lockouts never fire.** Spraying one or two passwords per account is designed to stay under them.
- **The 10-minute campaign window** misses the slow and adaptive attacks.
- **Company-wide daily counts** catch all four, and **MFA** is what actually saves the day: every break-in is the one service account without it, and the AI-style attacker guesses a company-name password that the others don't.

Fixes that hold up: MFA everywhere (service accounts too), a banned-password list with your company name and seasons in it, and alarms on company-wide failures per day, not just per address or per 10 minutes.

## Run it

```bash
python webui.py                                       # web page at http://127.0.0.1:8792
python spray.py                                       # the matrix in the terminal
python spray.py --style ai-adaptive --write-log a.csv # then try a.csv in the login story builder
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox both actions are read-only. "Test a sign-in log of your own" runs the same detections (all but lockouts) on a log you provide.

## Limits

- **A model of an attack, not the real thing.** Real sprays, real users and real login services are messier.
- **The detections are simple versions** of what a SIEM would run; the thresholds are mine.
- **Only use the ideas on systems you own.** This tool can't be pointed anywhere, on purpose.
