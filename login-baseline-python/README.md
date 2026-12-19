# Baseline login behaviour profiler

Learns each account's normal sign-in behaviour, then scores new sign-ins against it, with every reason listed. Normal is personal: 23:00 is fine for the night shift and odd for the accountant.

![Today's sign-ins scored against four weeks of history](docs/screenshot.png)

## The 60-second explanation

- **Learn** from history: the hours and days each account signs in, its places, networks, devices and apps, and how many sign-ins a day is normal.
- **Score** each new sign-in on how it differs: an hour they never use (+30) or rarely use (+15), a new day of the week, place, network, device or app, a scripted client, an unusual number of sign-ins.
- **Fair to newcomers:** accounts with fewer than 10 sign-ins are "still learning" and their scores are halved; accounts with no history at all are flagged for a look.
- By default the last day is "today" and everything before it is history; pick another split with `--test-from`.

## The AI angle

- **The right hour isn't enough.** An attacker, or an AI agent working for one, can be told to sign in at the victim's usual time. No single signal is trusted alone, so the sample's 09:31 sign-in from a new network and new device still scores medium, labelled "right hour, wrong everything else".
- **Scripts stand out**, unless scripts are that account's normal.
- **Clockwork is a fingerprint.** An account that signs in at the same minute every hour is automation. Fine for a service account; if it suddenly signs in off schedule from a new network (as the sample's `svc-sync` does at 14:37), that's worth a look.

## Data in

Sign-in records as CSV or JSON, read with the [login story builder](../login-story-python/)'s loose column matching (time, user, result, ip, location, device, user_agent). The sample is four weeks of synthetic routines plus a test day.

## Run it

```bash
python webui.py                          # web page at http://127.0.0.1:8779
python baseline.py                       # the sample in the terminal
python baseline.py signins.csv --test-from 2026-12-14
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox both actions are read-only.

## Limits

- **History is assumed clean.** If an attacker was already signing in during the learning period, their behaviour becomes "normal".
- **People change.** A new job, a holiday or a new laptop all score as unusual until the history catches up.
- **Hours are UTC.** Someone who travels across time zones will look odd.
- **Points are my judgement**, chosen to rank sensibly, and sit in `baseline.py` with their reasons.
