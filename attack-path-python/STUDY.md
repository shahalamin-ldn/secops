# Study guide: Attack path diagrammer

## In one sentence

Draw an attacker's route step by step using MITRE's official names, and see which tools in this toolbox would catch each step, and where the gaps are.

## The analogy

A heist movie storyboard. The crew's plan goes step by step: get in through the loading bay, cut the camera, open the safe, drive away. Next to each step you note which guard or camera would spot it. Any step with nothing next to it is a gap.

## How it works

1. **Pick a tactic, then a technique**, for each step, from MITRE ATT&CK (ordinary attacks) or ATLAS (attacks on AI).
2. **Each step is checked:** a technique placed under the wrong tactic gets a warning and is moved.
3. **Coverage:** every step shows which tools here would notice it. Steps nothing catches are marked as **gaps**.
4. **Export** an ATT&CK Navigator layer (gaps in red, covered in amber), Markdown for a report, or JSON to reopen later.
5. **Three ready-made paths:** phishing to ransomware, password spray to inbox takeover, and a support AI agent hijacked by a ticket.

## Words to know

- **Attack path / kill chain:** the sequence of steps an attacker takes.
- **Tactic:** the goal of a step, like "initial access".
- **Technique:** how it's done, like "phishing".
- **Coverage:** which steps your defences would notice.
- **Detection gap:** a step nothing would catch.
- **MITRE ATLAS:** ATT&CK's sister guide for attacks on AI systems.

## The AI-agent angle

- ATLAS steps sit beside ATT&CK ones, so a hijacked AI agent can be drawn as plainly as a phishing email: the ticket arrives, a hidden "system note" injects orders, the agent calls its export tool, pulls customer records and emails them out.
- Every step of that AI path maps to a tool built in this project except one: an honest gap.

## Its limits

- Coverage is a judgement mapping, not a test result.
- The Navigator layer only holds ATT&CK steps, because Navigator can't show ATLAS.
- A path is a story, not a proof: real attacks branch and loop.

## Try it

1. Load the AI agent path. Which step is the gap?
2. Use **Add a step** to put one at the end. Which tools would catch it?
3. Try putting a technique under the wrong tactic and see the warning.

## Check yourself

Q: What's the difference between a tactic and a technique?
A: The tactic is the attacker's goal at that step; the technique is how they achieve it.

Q: Why is marking gaps useful?
A: It shows exactly where to build or buy the next detection.

Q: Why is coverage here a judgement, not a fact?
A: It's a mapping of which tool would plausibly notice each step, not the result of testing real attacks against them.
