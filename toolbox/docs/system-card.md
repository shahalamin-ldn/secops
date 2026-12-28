# AI system card: the secops analyst agent

**Version:** 1.9, 28 December 2026. **Owner:** Shah Al-Amin. **Status:** a portfolio demonstration on synthetic data. It is not a production system and has not handled real incidents.

An AI system card is a one-page summary of an AI system for the people who have to trust it: what it's for, what it can and can't do, who stays in control, how it was tested, and what is still risky. It is written for a security lead, a risk or compliance reviewer, or a hiring manager, not for engineers alone.

## At a glance

| | |
| --- | --- |
| What it is | An AI agent that works security alerts using the secops toolbox, then writes a case note |
| How it connects | The toolbox's MCP bridge (`python -m toolbox.mcp`); any MCP-capable AI app, such as Claude Desktop, supplies the model |
| What it can do alone | Run the 99 read-only analysis actions listed to it |
| What needs a person | The 23 actions that change something (raising alerts, editing the allowlist, saving handoffs, the lab scan): a person approves each one |
| What it can never do | Reach secrets: secret actions are never listed to agents and are refused by name |
| Data | Synthetic samples only. Nothing in this repo is real |
| Who's in charge | The analyst who approves requests, and who can cut agents off with the kill switch |

## Intended use

- Working through a security alert on the toolbox's sample data: gathering evidence, tagging it with MITRE ATT&CK and ATLAS, recommending a verdict and next steps.
- Showing how an AI agent can be given real tools safely: least privilege, a human approving every change, untrusted data labelled as such, and everything logged.

## Not intended for

- **Real incidents or real company data.** It hasn't been evaluated on them.
- **Running unattended.** The design assumes a person is present to approve changes and review the case note.
- **Making final decisions.** The verdict is a recommendation. A person decides.
- **Running beside connectors that can send data out** (web, email, file writing) in the same AI app session, because of the lethal trifecta (see Known risks).

## How it works

1. An analyst gives the agent an alert, usually through the `investigate` prompt.
2. The agent picks tools from the list the bridge offers. Every call goes through the toolbox's agent gateway, which checks a secret token, the input's shape and a rate limit, then applies the rules: read runs, write waits for a person, secret is refused.
3. Every tool result comes back labelled as untrusted, with an injection-risk score from the IOC extractor's scanner, wrapped in a random marker so attacker text can't fake the end of the data.
4. The agent writes a case note: summary, timeline, evidence, tags, verdict, confidence, next steps, and what it could not confirm.

The AI model itself belongs to whoever provides the AI app, not to this project. Tool outputs are sent to that model provider as part of the conversation.

## Human oversight

| Control | What it does |
| --- | --- |
| Approval for every change | Write requests wait on the toolbox homepage; approvals can't come through the agent's door; they expire after 15 minutes |
| Warnings on the approval card | A request that comes within 5 minutes of risky tool output, or whose own input contains AI-aimed text, is shown with a red warning |
| Kill switch | One click closes the agents' door and cancels everything waiting |
| Audit log | Every call, its decision and its output's injection risk. It never stores what was analysed |
| Agent behaviour monitor | Learns the agent's normal and flags hijack signs, including people rubber-stamping approvals |
| A case note that admits gaps | The playbook requires a "could not confirm" section instead of guesses |

## Evaluation

| What was tested | Result |
| --- | --- |
| Injection scanner against 50 synthetic attacks | 11/50 caught before fixes, 50/50 after |
| The same scanner on 15 hold-out attacks never used while fixing | 2/15 before, 9/15 after (the honest number) |
| Harmless messages wrongly flagged | 2/15 before, 0/15 after |
| Guardrails, with each attack goal tried for real | Changes, secrets, fake data markers and runaway loops blocked. A wrong verdict can't be blocked technically; data leaving through other connectors is outside the toolbox |
| The toolbox's own MCP server through the MCP scanner | Nothing serious; three fields worth a look |
| Agent behaviour monitor on a synthetic week | All nine planted behaviours flagged; a normal day produced nothing serious |
| Automatic checks | 591 tests and the red-team score gate run on every change, on Python 3.11 and 3.13 |

**Not yet evaluated:** a real AI model under attack. The harness exists (`python redteam.py --model ollama:<model>`), but no model's resistance has been measured. One recorded run, shown on the replay page, is a reconstruction, not a benchmark.

## Known risks and limits

| Risk | Status |
| --- | --- |
| **The lethal trifecta.** Private data, untrusted content and a way to send data out in one session. The toolbox never sends data out, but other connectors in the AI app could | Open. Mitigation is setup: run the agent with only the secops connector |
| Prompt injection the scanner misses (paraphrases, unlisted languages) | Partly mitigated. The scanner is keyword-based; least privilege and approvals are the real defence |
| A wrong verdict in the case note | Partly mitigated. No technical block; relies on the model and a person reviewing the note and its raw evidence |
| A person approving a bad request | Partly mitigated by warnings and the monitor; still a human judgement |
| A malicious MCP server in the same app | Partly mitigated: check servers with the MCP server scanner before plugging them in |
| Tools mislabelling their own powers | Partly mitigated: each tool declares read, write or secret; there is no automated check that the label is true |

The full analysis, with 16 threats mapped to frameworks and the proof behind each status, is in the [threat model](threat-model.md).

## Regulation and standards

This is not legal advice. It records how the agent relates to the main frameworks as of December 2026.

**EU AI Act.** The Act sorts AI systems by risk. An internal analyst assistant like this one isn't in the Act's list of high-risk uses (Annex III) and doesn't interact with the public, so as a demonstration it falls in the minimal-risk group. A real deployment would need its own assessment: for example, an operator of critical digital infrastructure using it as a safety component should check Annex III point 2. The rule on AI literacy for staff who use AI (Article 4) has applied since February 2025. Under the 2026 Digital Omnibus agreement, most high-risk obligations now start on 2 December 2027, not August 2026. Obligations on general-purpose models fall on the model's provider, not on this project.

**UK AI Cyber Security Code of Practice** (DSIT, January 2025; mirrored by the ETSI standard EN 304 223). How the agent maps to its 13 principles:

| Principle | How this project addresses it |
| --- | --- |
| 1 Raise awareness of AI security threats and risks | The study guide, the replay page, and the tools' plain-English write-ups |
| 2 Design your AI system for security as well as functionality and performance | Least privilege by design: read, write and secret tiers enforced at one gateway |
| 3 Evaluate the threats and manage the risks to your AI system | The threat model, kept up to date as defences are added |
| 4 Enable human responsibility for AI systems | Approvals for every change, warnings, kill switch, case notes as recommendations |
| 5 Identify, track and protect your assets | Every tool declares its actions and their effect; secrets never reach agents |
| 6 Secure your infrastructure | Localhost only, Host and Origin checks, a gateway token, rate limits |
| 7 Secure your supply chain | No third-party Python packages; CI actions pinned to commits; the MCP server scanner |
| 8 Document your data, models and prompts | This card, the playbook in the repo, synthetic data documented in each tool |
| 9 Conduct appropriate testing and evaluation | The red team, the hold-out set, 591 tests on every change |
| 10 Communication and processes with end-users and affected entities | Partly: this card and the README. No real users yet |
| 11 Maintain regular security updates, patches and mitigations | Red-team findings fixed and re-measured; the score gate stops regressions |
| 12 Monitor your system's behaviour | The audit log and the agent behaviour monitor, with a compromise playbook |
| 13 Ensure proper data and model disposal | The audit log lives in memory and is cleared on restart; no model is trained or stored here |

## Change log

- **1.9, 28 December 2026.** Added the security policy generator (three read-only actions); counts updated.
- **1.8, 28 December 2026.** Added the AI security auditor (three read-only actions). It audits this system too: pass, with advisories that the log doesn't last and that no real AI model has been attack-tested; counts updated.
- **1.7, 28 December 2026.** Added the email threat benchmark (four read-only actions) and improved the phishing analyser on its practice half; its exam score (4 of 10 pairs) is published in its README; counts updated.
- **1.6, 28 December 2026.** Added the summary laundering checker (two read-only actions); fixed patterns in the shared injection checks that hostile whitespace could slow down; counts updated.
- **1.5, 28 December 2026.** Added the phishing email analyser and an Email stage (two read-only actions); widened two prompt-injection rules shared with the IOC extractor after it missed a politely worded note to AI assistants (red-team results unchanged); counts updated.
- **1.4, 27 December 2026.** Added the secrets scanner (two read-only actions; returns masked values only, never a whole secret); counts updated.
- **1.3, 27 December 2026.** Added the Azure misconfiguration checker and a Cloud stage; counts updated.
- **1.2, 21 December 2026.** Added the AI agent firewall and the login anomaly detector; counts updated.
- **1.1, 20 December 2026.** Added the training data poisoning lab and a test that every action labelled read changes no files and opens no connections; counts updated.
- **1.0, 20 December 2026.** First card, written after the red team, the MCP server scanner, the agent behaviour monitor and automatic checks.

## Sources

- [AI Cyber Security Code of Practice (DSIT)](https://www.gov.uk/government/publications/ai-cyber-security-code-of-practice)
- [Mapping global AI security standards to ETSI EN 304 223 (DSIT)](https://www.gov.uk/government/publications/mapping-global-ai-security-standards-regulations-and-guidance)
- [Digital Omnibus on AI (European Parliament legislative train)](https://www.europarl.europa.eu/legislative-train/package-digital-package/file-digital-omnibus-on-ai)
- [EU AI Act Omnibus agreement: postponed high-risk deadlines (Gibson Dunn)](https://www.gibsondunn.com/eu-ai-act-omnibus-agreement-postponed-high-risk-deadlines-and-other-key-changes/)
