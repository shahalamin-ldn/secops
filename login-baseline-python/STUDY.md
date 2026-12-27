# Study guide: Baseline login behaviour profiler

## In one sentence

It learns each account's normal sign-in routine, then scores new sign-ins on how different they are, with every reason listed.

## The analogy

A receptionist who has worked at the front desk for years. They know the night cleaner arrives at 23:00 and the accountant never comes in after 18:00. The same 23:00 arrival is normal for one and odd for the other. Normal is personal.

## How it works

1. **Learn** from history: the hours and days each account signs in, its places, networks, devices and apps, and how many sign-ins a day is normal.
2. **Score** each new sign-in on how it differs: an hour they never use (+30) or rarely use (+15), a new day, place, network, device or app, a scripted client, an unusual number of sign-ins.
3. **Be fair to newcomers:** accounts with little history are "still learning" and their scores are halved.
4. By default the last day is "today" and everything before it is history.

## Words to know

- **Baseline:** what normal looks like for one account, learned from history.
- **Sign-in log:** the record of every login, with time, place, device and result.
- **User agent:** the text a browser or app sends to say what it is. Scripts have their own.
- **Service account:** an account used by a program, not a person.
- **UTC:** the world's reference time zone.

## The AI-agent angle

- An attacker, or an AI agent working for one, can be told to sign in at the victim's usual hour. No single signal is trusted alone: the sample's 09:31 sign-in from a new network and device still scores medium, "right hour, wrong everything else".
- Scripts stand out, unless scripts are that account's normal.
- Clockwork is a fingerprint: an automated account signing in off schedule from a new network (the sample's `svc-sync` at 14:37) is worth a look.

## Its limits

- History is assumed clean. If an attacker was already signing in during the learning period, they become "normal".
- People change: a new job, holiday or laptop scores as unusual until history catches up.
- Hours are in UTC, so travellers look odd.

## Try it

1. Press **Load four weeks of sample sign-ins** and look at today's scores.
2. Find the 09:31 sign-in. Which signals pushed it up even though the hour was right?
3. Find `svc-sync`. Why is its 14:37 sign-in odd?

## Check yourself

Q: Why is the same sign-in time normal for one person and odd for another?
A: Each account gets its own baseline. 23:00 is normal for the night shift and unusual for someone who works nine to five.

Q: Why isn't the right hour enough to make a sign-in safe?
A: Attackers can copy the hour. The tool looks at everything else too: network, device, place and app.

Q: What goes wrong if an attacker was active during the learning period?
A: Their behaviour becomes part of normal, so the tool won't flag it.
