# Study guide: Login anomaly detector

## In one sentence

It reads a login log and finds the attacks: from the simple "five wrong passwords in an hour" rule to spraying, stuffing, MFA fatigue, impossible travel and attackers pacing themselves.

## The analogy

A security guard watching the front door. Version 1 of the guard has one rule: "if someone gets the door code wrong five times in an hour, raise the alarm". Version 2 is the experienced guard who also notices the person trying one code on every door in the building, the colleague who was in London at 9am and Singapore at 9:30, and the person who tries four times an hour all day so they never hit five.

## How it works

1. **Version 1 (the brief):** count failed logins per user per clock hour. Five in the same hour raises an alert.
2. **Version 2 adds five layers:**
   - **Better counting:** a rolling 60 minutes instead of clock hours, and "guessed it" (a success right after several failures).
   - **Across users:** password spraying, credential stuffing, and one account attacked from many addresses.
   - **Unusual for this person:** new country, new device, impossible travel, odd hours.
   - **AI-agent tells:** machine rhythm, low-and-slow guessing, MFA fatigue, and text aimed at an AI reviewer hidden in a log field.
   - **Useful alerts:** findings grouped into one incident per account or attacker, scored, with a plain "why" and what to do next.
3. A column detective reads exports with different column names, like Entra ID sign-in logs.

## Words to know

- **Brute force:** guessing passwords for one account over and over.
- **Password spraying:** trying one common password on many accounts.
- **Credential stuffing:** trying usernames and passwords leaked from other websites.
- **MFA fatigue:** spamming someone with sign-in prompts until they tap "approve".
- **Impossible travel:** two logins too far apart to travel between in the time.
- **Threshold:** the number that triggers an alert.
- **False positive:** an alert about something harmless.

## The AI-agent angle

- AI agents are patient and precise. They pace guesses to stay just under a limit ("low and slow") and work at machine rhythm.
- Agents run spraying and stuffing across thousands of accounts at once, which a per-user rule can't see.
- Attackers now hide notes aimed at the AI reviewing the logs. The tool flags them.

## Its limits

- It only sees what's in the log. If the log is missing a column (like location), those checks can't run.
- Thresholds are judgement calls tuned on synthetic data.
- An attacker using a stolen password correctly the first time, from a normal place, looks like a normal login.

## Try it

1. Press **Find the attacks** on the sample, then open the answer key. Did it catch every planted attack?
2. Press **Randomise** a few times and run it again. Does it still catch them?
3. Press **Clear**, paste a CSV of your own made-up logins, and see what the column readout recognises.

## Check yourself

Q: Version 1 missed six guesses in six minutes. How?
A: Three fell in one clock hour and three in the next, so neither hour reached five. Version 2 uses a rolling 60 minutes.

Q: What's the difference between password spraying and brute force?
A: Brute force tries many passwords on one account. Spraying tries one password on many accounts, so each account only fails once or twice.

Q: Why is "low and slow" a sign of an AI agent?
A: It takes patience and precision to stay just under a limit all day. Machines do that easily; people rarely do.
