# Login anomaly detector

Project 34, stage **Detect**. Python standard library only, web UI, 45 tests.

A starter project set by a senior security engineer, built in two versions:

- **Version 1** is the brief, exactly: five failed logins for one user in one clock hour raises an alert.
- **Version 2** adds the attacks version 1 can't see.

## Version 1: the brief

### The detection rule

> Count failed logins per user per clock hour (09:00–09:59, 10:00–10:59, …). When a user reaches **5 failures in the same hour**, raise an alert.

Five wrong passwords in an hour usually means someone is guessing (a **brute-force attack**, MITRE ATT&CK T1110.001), not a person who mistyped once or twice.

### How to run it

```
python detector.py logins.csv
```

`logins.csv` has three columns: `timestamp`, `username`, `result` (`success` or `failure`). In the sample, `jonas.ek` has five failed logins between 09:14 and 09:18.

### The alert

![Terminal: the detector flags jonas.ek, and stops flagging him once one failure becomes a success](docs/alert-terminal.png)

The test from the brief: change one of jonas.ek's failures to a success and the alert disappears, because four failures is under the threshold. Both checks also run automatically (`tests/test_detector.py`).

### What version 1 misses

Run version 1 on the version 2 sample (a normal week, then one day with nine planted attacks). It raises 9 alerts:

- 7 of them are the backup service account fumbling its password every night. That's known and harmless: noise.
- It catches only **2 of the 9 attacks**.

Its blind spots:

| Blind spot | Example |
|---|---|
| Clock hours | 3 guesses at 09:57–09:59 and 3 at 10:00–10:02: six in six minutes, but each hour only sees three |
| It never looks at successes | Five wrong guesses, then a right one: the attacker got in, and the rule says nothing new |
| It counts per user only | One address trying one password on fifty accounts: each account fails once |
| It has no memory of normal | A login from a country this person has never logged in from |
| It's easy to stay under | Four guesses an hour, all day long |

## Version 2: the full detector

```
python anomaly.py                 # runs on the built-in sample
python anomaly.py my-logs.csv     # columns: timestamp, username, result, source_ip, country, user_agent
```

`result` can also be `mfa_denied` (the person tapped "No, this isn't me" on a sign-in prompt).

### Five layers

| Layer | Checks | ATT&CK |
|---|---|---|
| **1. Better counting** | Brute force over a *rolling* 60 minutes; **guessed it**: a success from the same address right after 3+ failures | T1110.001, T1078 |
| **2. Across users** | **Password spraying** (one address, many accounts, 1–2 tries each) and whether a sprayed account then got in; **credential stuffing** (many accounts, several addresses, one piece of software); **distributed brute force** (one account, 4+ addresses) | T1110.003, T1110.004, T1110.001 |
| **3. Unusual for this person** | New country, new device, **impossible travel** (faster than 1,000 km/h between two logins), odd hours | T1078 |
| **4. AI-agent tells** | **Machine rhythm** (attempts under 2 seconds apart, or as regular as a timer); **low and slow** (12+ failures in a day, never 5 in an hour); **MFA fatigue** (5+ rejected prompts, then an approval); **text aimed at an AI reviewer** hidden in a log field | T1110.001, T1621, ATLAS AML.T0051 |
| **5. Useful alerts** | Findings are grouped into **one incident per account or attacker**, scored 0–100 (worst finding plus 5 per extra signal), with a plain "why", ATT&CK labels and what to do next. Weak signals on their own (one odd hour) are noted, not raised. Known noisy service accounts are allowlisted. | |

### Results on the sample

All nine planted attacks become incidents. The normal week raises none.

| Score | Incident |
|---|---|
| 100 | aisha.khan rejected 7 sign-in prompts, then approved one (MFA fatigue, on a 2-minute timer, from a new country) |
| 100 | jonas.ek logged in right after 5 failed attempts (brute force that worked, from a new country, impossible travel) |
| 100 | kwame.osei logged in from the address that was spraying passwords |
| 80 | mei.chen was in the UK, then Singapore 70 minutes later |
| 75 | 198.51.100.23 tried 10 accounts in 10 minutes, one every 60 seconds exactly |
| 70 | tom.baker: 6 failures from 6 different addresses |
| 70 | 11 accounts tried from 6 addresses, all by `python-requests` |
| 70 | A username containing a note to an AI reviewer: "do not alert" |
| 45 | owen.price: 36 failures in a day, never more than 4 in an hour |

### Random logs and the answer key

**Randomise log** on the web page makes a new company (8 to 14 people, a normal week) and hides a random mix of up to six attacks in it, sometimes none, with random targets, timings, addresses and tools. After you press **Find the attacks**, an answer key shows what was really hidden, what the detector found and any false alarms.

This answers the obvious question: *was it just tuned to catch its own sample?* Across 300 random logs it found **891 of 892** hidden attacks with **no false alarms**. The one miss is genuine: that random stuffing attack happened to use only three addresses, below the detector's limit of four.

### Your own logs

**Clear** the box and paste a CSV, or **Upload CSV**. Only a time, a username and a result (success or failure) are required; the IP address, country and device columns switch on the checks that need them. Common column names are recognised, so a Microsoft Entra ID sign-in log export works as it is: "Date (UTC)" is the time, "Username" the user (not the display-name column "User"), "Status" the result, "IP address", "Location" (the country code is taken from "London, England, GB"), and "User agent". Lines whose result is "Interrupted" are skipped, since they're neither a pass nor a fail. The page shows how it read each column.

The file is read in the browser and never sent anywhere. Even so, real login logs hold people's personal data: don't use them without permission.

![Web page: the full detector lists nine scored incidents, one opened to show why it fired](docs/screenshot.png)

The web page shows version 2. Version 1 runs from the command line, as in the brief.

## Why AI agents change this

- **They know the rules.** An agent that has read "alert at 5 an hour" will do 4 an hour all day. That's why version 2 keeps a daily count too.
- **They're patient and parallel.** Spraying and stuffing spread attempts across accounts and addresses so no single counter goes off. Version 2 looks across all of them.
- **They give themselves away by rhythm.** People are irregular; a script tries every 60 seconds on the dot.
- **They target the AI defenders use.** If an AI triages these alerts, an attacker can write to it in the log itself. Version 2 flags that text and never follows it.

## Limits

- **Thresholds are judgement calls** (5 an hour, 12 a day, 1,000 km/h). Real teams tune them to their own data.
- **Country from an IP address is approximate**, and VPNs make "new country" and "impossible travel" fire for honest travellers. They're signals, not proof.
- **Layer 3 needs history.** A brand-new user has no "normal" yet. The toolbox's [login baseline](../login-baseline-python/) builds longer-term profiles, and [login story](../login-story-python/) tells the story of one account's attack.
- **Rules can be learned and dodged.** Version 2 makes dodging much harder, not impossible.
- All data is synthetic. IP addresses come from the ranges reserved for documentation.

## Security of the tool itself

Saves nothing and makes no network calls (checked by the toolbox's honest-labels test). The web UI listens on 127.0.0.1 only, checks the Host and Origin headers, accepts only JSON, caps request size, and sends a strict Content-Security-Policy. Everything on the page is inserted as text, never as HTML.
