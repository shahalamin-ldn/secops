# Study guide: Escalation decision helper

## In one sentence

Answer a few questions about an alert and it tells you how urgent it is, who to bring in and by when, what to do and not do, and gives you a message ready to send.

## The analogy

The laminated card by the fire alarm: "If you see smoke, do this, call these people, don't use the lift". At 3am, under pressure, nobody thinks clearly. The card thinks for you, and it shows you which rule gave each answer.

## How it works

1. **Seven questions and some tick boxes:** what's affected, is it spreading, is personal data involved, was an AI agent tricked, did a "leader" ask for something by voice or video, and so on.
2. **Priority P1 to P4**, with the reasons. The highest matching rule wins, so one serious fact is enough.
3. **Who and when:** incident commander, IT, identity team, data protection officer, legal, finance, comms, the AI platform owner, each with "now", "15 minutes", "1 hour" or "today".
4. **Do now and don't:** first steps, and the mistakes people make under pressure.
5. **Clocks:** next update, likely breakout, and the ICO's 72 hours if personal data is involved.
6. **A message** for the incident channel, with links defanged.

## Words to know

- **Escalation:** bringing in more senior or specialist people.
- **P1 to P4:** priority levels, P1 being the most urgent.
- **Data protection officer (DPO):** decides whether a breach must be reported.
- **Deepfake:** AI-generated fake voice or video of a real person.
- **Breakout:** when an attacker moves on from the first machine.
- **Defanged link:** written as `evil[.]example` so it can't be clicked.

## The AI-agent angle

- **Spreading in minutes:** P1 even if you're only suspicious. Contain first.
- **Our own AI agent was tricked:** at least P2. Pause it or cut its tool access, revoke its keys, and **don't ask the same agent to investigate itself**.
- **A leader asks for something urgent by voice or video:** verify on a number you already hold. AI can clone a voice or face from a short public clip.
- **Cloud or AI keys involved:** bring in the cloud team within 15 minutes; stolen keys get abused within minutes.

## Its limits

- It's only as good as the answers you give it.
- The timings are sensible defaults, not a standard.
- It suggests; a person still decides.

## Try it

1. Describe an alert where your own AI agent was tricked. What priority and "don't" items appear?
2. Tick that it's spreading to many machines. How does the answer change?
3. Add that personal data may be involved, and find the ICO clock.

## Check yourself

Q: Why shouldn't you ask a tricked AI agent to investigate itself?
A: It may still be under the attacker's influence, so its findings can't be trusted.

Q: Why isn't a familiar voice on the phone proof?
A: AI can clone a voice from a short public clip. Call back on a number you already hold.

Q: Why does one serious fact make an alert urgent?
A: The highest matching rule wins, so you can't average a serious sign away with lots of harmless ones.
