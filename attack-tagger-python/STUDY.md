# Study guide: ATT&CK tagger

## In one sentence

Paste an incident note and it suggests which MITRE ATT&CK techniques it describes, showing the exact words behind each suggestion.

## The analogy

A translator between analysts and dashboards. An analyst writes "they dumped LSASS with mimikatz". The dashboard needs the standard code `T1003.001`. It's like turning "my chest hurts when I breathe" into a doctor's diagnosis code, so every hospital records it the same way.

## How it works

1. It cleans the text (case, hyphens, spacing) while remembering where each word was.
2. It finds explicit IDs like `T1566.002` and checks they exist.
3. It matches about 200 phrase lists plus the technique names.
4. It checks for negation in the same sentence ("no ransomware"), and puts those in a "possibly ruled out" list instead.
5. It keeps the most specific match when a technique and its sub-technique both fit.
6. It gives each suggestion a confidence: explicit, strong or possible. **A person ticks or unticks each one.**
7. It exports a report, CSV, JSON, or a layer for MITRE's ATT&CK Navigator.

## Words to know

- **MITRE ATT&CK:** a public field guide of attacker habits, each with a standard ID.
- **Tactic:** the attacker's goal at a step, like "initial access" or "exfiltration".
- **Technique / sub-technique:** how they do it, like `T1566` phishing and `T1566.002` phishing with a link.
- **MITRE ATLAS:** the matching guide for attacks on AI systems.
- **Negation:** "no ransomware was found" mentions ransomware but rules it out.
- **Navigator layer:** a file that colours in techniques on MITRE's matrix view.

## The AI-agent angle

- ATT&CK v20 added techniques involving AI, like prompt injection (`T1698`, `T1699`) and attackers using AI tools.
- ATLAS goes deeper on attacks against AI systems. Both are included, because attackers using AI agents and attacks on companies' own agents are the newest things analysts have to label.
- There's no AI model inside: incident text can contain text written to trick tools, so the tagger treats it as hostile input.

## Its limits

- It matches phrases, so unusual wording can be missed and odd sentences can mislead it.
- It only suggests; it should never decide alone.
- IDs change between ATT&CK versions. It maps 149 retired IDs to their replacements, but older tools may not.

## Try it

1. Press **Load sample** then **Suggest techniques**. Click a suggestion to see the words that triggered it.
2. Switch to **Marked up** to see the highlighted text.
3. Add "no ransomware was found" to the note and suggest again. Where does it go?

## Check yourself

Q: Why do teams tag incidents with ATT&CK IDs?
A: Everyone uses the same codes, so reports from different teams can be compared and counted.

Q: Why does the tool only suggest techniques?
A: Wording is messy. A keyword match can be wrong, so a person has to confirm each one.

Q: What happens to an old ID like T1562.001?
A: The tool tells you its replacement (T1685) instead of silently dropping it.
