# Study guide: New outbound IP and domain tracker

## In one sentence

It lists the places your computers connected to today that they've never connected to before, with the oddest first.

## The analogy

A doorman's logbook of every delivery van that visits. Most vans come every week. A van nobody has ever seen, with no company name, arriving every 17 seconds at 3am, goes to the top of the page.

## How it works

1. **Learn** every destination (a domain, or an IP when there's no name) from the history.
2. **List today's first-seen destinations** for each machine and score them:
   - Never seen from any machine (+35).
   - A raw public IP with no name, an unusual port, or 5 MB or more sent out.
   - Connecting on a timer (beaconing, +25).
   - A lookalike of a familiar name, like `c0rp.example` (+25).
   - A random-looking name.
   - An AI service that isn't the approved one (+20).
   - Appearing on 5+ machines at once lowers the score: that's usually a planned rollout.
3. Destinations are defanged so nothing is clickable.

## Words to know

- **Outbound connection:** your computer reaching out to somewhere else.
- **Domain / IP address:** a website's name, and the number behind it.
- **Port:** a numbered door; web traffic normally uses 443.
- **Beaconing:** malware phoning home on a regular timer for instructions.
- **Command and control (C2):** the attacker's server that infected machines talk to.
- **Shadow AI:** AI tools staff use without approval.

## The AI-agent angle

- AI agents call AI model APIs to decide their next step, so a machine talking to an AI service for the first time is worth a look.
- Staff pasting company data into unapproved AI tools is a leak in its own right.
- In the sample, a Python script on a marketing machine calls an unapproved model API every 17 seconds at 3am. It tops the list.

## Its limits

- New isn't bad: people visit new sites all day. The score decides what's worth a look.
- Cloud services share addresses, so an attacker on a big cloud provider can look familiar.
- AI services are recognised by a list and keywords. Add the ones your company uses.

## Try it

1. Press **Analyse the sample two weeks of connections**.
2. Read the top finding. Which signals added up?
3. Find a lookalike domain. What's it pretending to be?

## Check yourself

Q: Why does appearing on many machines at once lower the score?
A: It usually means a planned rollout of new software, not an attack.

Q: What is beaconing, and why is it suspicious?
A: Connecting on a regular timer. Malware does it to check in with the attacker's server for orders.

Q: Why flag an unapproved AI service?
A: It may be an AI agent deciding its next step, or staff sending company data somewhere nobody approved.
