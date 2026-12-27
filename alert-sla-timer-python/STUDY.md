# Study guide: Alert SLA timer

## In one sentence

It counts down every alert's deadlines, most urgent first, and turns a really bad alert into a major incident room with a commander, a checklist and the right clocks.

## The analogy

A&E. Every patient gets a priority: a heart attack is seen before a sprained wrist, and each priority has a target time. When a major emergency comes in, the hospital switches mode: one person takes charge, everyone follows a checklist, and the clock never stops.

## How it works

1. **Each alert gets a severity**, P1 (critical, attack happening now) to P4 (low).
2. **Two clocks per alert**, both starting at detection: **acknowledge** (someone owns it) and **resolve** (it's dealt with). P1 is 15 minutes and 4 hours; P4 is 24 hours and 5 days. Each clock turns amber at 75% and red when missed.
3. **Declare a major incident** on a P1 and the incident room opens:
   - the time since detection;
   - the next status update due (every 30 minutes);
   - the **ICO 72-hour clock** if personal data may be involved;
   - a first-hour checklist: name a commander, open the bridge, scope, contain, preserve evidence, cut off AI agents;
   - a timeline of everything posted.

## Words to know

- **SLA (service level agreement):** a promise about how fast something will be done.
- **Severity / priority:** how serious an alert is, P1 to P4.
- **Acknowledge:** someone has taken ownership of the alert.
- **Incident commander:** the one person in charge during a major incident.
- **Bridge:** the single call everyone joins during an incident.
- **ICO:** the UK's data protection regulator. Reportable personal data breaches must be reported within 72 hours of discovery.
- **Containment:** stopping an attack spreading, for example by isolating a machine.

## The AI-agent angle

- In the first reported AI-orchestrated espionage campaign, the AI made thousands of requests, often several per second. An attacker at that speed doesn't wait for the morning shift.
- The severity suggester raises alerts that look automated.
- The checklist has a step for cutting off AI agents; in the toolbox that's a real kill switch.

## Its limits

- The SLA numbers are typical, not a standard; every team sets its own.
- It's a timer and checklist, not a ticketing system: nothing is saved between sessions on the website.
- Whether a breach must be reported to the ICO is a decision for the data protection officer.

## Try it

1. Press **Load sample queue** and look at which clocks are amber or red.
2. Press **Open incident room** and work through the checklist. Name a commander.
3. Press **Personal data may be involved** and see the ICO clock start.

## Check yourself

Q: When do the SLA clocks start: when the alert is detected or when someone types it in?
A: At detection. Changing the severity doesn't reset them either.

Q: When does the ICO 72-hour clock start?
A: When you discover the breach, not when it happened and not when the investigation ends.

Q: Why isolate a machine rather than switch it off?
A: Switching off loses what's in memory, which can be vital evidence.
