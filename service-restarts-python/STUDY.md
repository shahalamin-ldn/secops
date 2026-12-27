# Study guide: Service restart frequency monitor

## In one sentence

It learns how often each background service normally restarts, flags unusual restarts, and treats a security service being stopped as serious.

## The analogy

A building's alarm system. A light bulb blowing now and then is normal. The CCTV switching off ten times in half an hour is not a fault: someone keeps pulling the plug.

## How it works

1. **Count stops** per machine, per service, per day, and learn the normal from history.
2. **Flag** a day with far more stops than usual, and bursts of 5+ stops in 30 minutes.
3. **Ignore maintenance:** when a service stops on 30% or more of machines in the same hour (patch night), those stops don't count.
4. **Security services get a higher bar:** EDR, Sysmon, antivirus, log forwarding, backup and AI guardrails. One stop by a person's account, or a stop not followed by a start within 10 minutes, is flagged.
5. Each finding has a daily chart.

## Words to know

- **Service:** a program that runs in the background, like antivirus or a backup agent.
- **EDR (endpoint detection and response):** security software that watches a computer for attacks.
- **Sysmon:** a Windows tool that records detailed activity for security teams.
- **Defence evasion:** an attacker switching off or blinding security tools.
- **Crash loop:** a service that keeps crashing and restarting.
- **Patch night:** planned maintenance when many machines restart services together.

## The AI-agent angle

- Persistence pays for machines. An AI agent will stop a security agent over and over until the watchdog gives up. In the sample, `EDRAgent` on one laptop is stopped nine times in 18 minutes, then the backup agent is stopped too.
- AI guardrails are security services. The sample's `AIGateway-Guardrails` crash-loops 18 times after a bad config change. Every restart is a gap where prompts may pass unfiltered.

## Its limits

- Security services are recognised by name. Add your own products' names.
- An attacker who stops logging first leaves no stop event to see. Silence is its own warning.
- "Today" is the last day in the data.

## Try it

1. Press **Analyse the sample two weeks of service events**.
2. Find the EDRAgent finding and look at its chart. What else was stopped after it?
3. Find the patch night. Why wasn't it flagged?

## Check yourself

Q: Why is a security service stopping treated differently from an ordinary one?
A: Attackers switch off security tools before doing damage, so even one unexplained stop matters.

Q: How does the tool avoid flagging patch night?
A: When the same service stops on 30% or more of machines in the same hour, it's treated as maintenance.

Q: Why are AI guardrails counted as a security service?
A: While they're down, prompts and responses can pass unchecked.
