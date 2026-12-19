# ATT&CK tagger

Paste an incident note or threat report. The tool suggests which [MITRE ATT&CK](https://attack.mitre.org/) techniques it describes, and shows the exact words that made it suggest each one. It also covers [MITRE ATLAS](https://atlas.mitre.org/), the matching list for attacks on AI systems.

![The tagger with the sample incident loaded](docs/screenshot.png)

## The 60-second explanation

- **ATT&CK is a field guide of attacker habits.** Every known trick has a standard ID. "Stole passwords from memory" is `T1003.001`. Everyone in security uses the same IDs, so a report from one team can be compared with another's.
- **Tagging is translation.** Analysts write "they dumped LSASS with mimikatz". A dashboard needs `T1003.001`. This tool does the translation and shows its evidence.
- **It only suggests.** A person ticks or unticks each one. Wording is messy, so a keyword tool alone should never be trusted to decide.
- **The AI angle.** ATT&CK v20 now has techniques for attacks that involve AI, such as prompt injection (`T1698`, `T1699`) and attackers using AI tools (`T1588.007`). ATLAS goes deeper on attacks against AI systems. Both are included, because attackers using AI agents and attacks on companies' own agents are the newest thing analysts must label.

## Try it

Needs Python 3.10 or newer (tested on 3.13). No packages to install.

```bash
python webui.py            # then open http://127.0.0.1:8766
python attack_tagger.py --demo
python attack_tagger.py report.txt --format navigator > layer.json
python attack_tagger.py --lookup T1059.001
python -m unittest discover -s tests
```

CLI formats: `text`, `json`, `csv`, `navigator`. `--strong-only` hides name-only matches.

## What it does

1. Cleans the text (case, hyphens, spacing) while remembering where each word was.
2. Finds explicit IDs such as `T1566.002` and checks they exist.
3. Matches about 200 phrase lists (my own) plus technique names.
4. Checks for negation in the same sentence ("no ransomware", "never opened the attachment"). Those go in a "possibly ruled out" list, not the suggestions.
5. Keeps the most specific match when a technique and its sub-technique both fit.
6. Gives each suggestion a confidence: explicit, strong (a known phrase) or possible (only the technique's name).

## A real-world lesson: IDs change

ATT&CK v20 renumbered a lot. Disabling security tools was `T1562.001`; it is now `T1685` in a new tactic called Defense Impairment. Clearing Windows logs moved from `T1070.001` to `T1685.005`. Old reports and old tools still use the old IDs. This tool ships MITRE's own retired-to-new map (149 IDs), and tells you the replacement instead of silently dropping an old ID.

## Design choices

- **Hostile input.** Incident text can contain anything, including text written to trick tools. Control and invisible characters are shown, not run. CSV cells that start with `=`, `+`, `-` or `@` are defused. The server accepts only JSON on localhost, checks Host and Origin, caps size, and sends a strict Content-Security-Policy.
- **No AI model inside.** The tagger is plain rules, so the same text always gives the same answer and it cannot itself be prompt-injected.
- **Evidence for everything.** Every suggestion quotes the words behind it.
- **Standard library only.** Nothing to install; `build_data.py` needs PyYAML only to refresh the data.

## Limits

- Rules can miss rewording and can match the wrong thing. It is a first pass for a human, not a verdict.
- Negation detection looks at the same sentence only. "It is not true that X did not happen" will fool it.
- Phrase lists cover common techniques, not all 706.
- The Navigator export follows the layer 4.5 format from MITRE's documentation. I have not opened it in the real ATT&CK Navigator yet.
- Only English text.
- ATLAS techniques are shown in the tool but are not in the Navigator layer, which is ATT&CK only.

## Sources

- ATT&CK: https://attack.mitre.org/ (data: https://github.com/mitre-attack/attack-stix-data)
- ATLAS: https://atlas.mitre.org/ (data: https://github.com/mitre-atlas/atlas-data)
- Attribution and licences: [NOTICE.md](NOTICE.md)

Sample text is synthetic.
