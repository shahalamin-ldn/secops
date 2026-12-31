# secops

[![Checks](https://github.com/shahalamin-ldn/secops/actions/workflows/checks.yml/badge.svg)](https://github.com/shahalamin-ldn/secops/actions/workflows/checks.yml)

Small, working security tools that I build to learn defensive security, with a focus on the newest threat: attackers using AI agents, and attacks aimed at the AI agents that companies now run.

Each tool has its own folder, a README that explains the idea for someone new to security, tests, and synthetic sample data only (no real logs, credentials or targets).

## Start here

Run every tool from one homepage: `python -m toolbox` from the repo folder, then open http://127.0.0.1:8700. The [toolbox](toolbox/) lays the tools out along the path an alert takes. It also sets the rules an AI agent would have to follow to use them: read-only tools allowed, changes wait for a person to approve them, secrets never.

![The alert path animation](toolbox/docs/alert-path.gif)

## Tools

| Tool | What it does | Status |
| --- | --- | --- |
| [Security policy generator](security-policy-python/) | Explains security policies on one page, writes a plain one-page policy for a company from a few answers (with rules for AI assistants and agents), lists the promises to check before sharing it, and finds vague, missing and out-of-date rules in an old one. Based on current NCSC, Cyber Essentials and ICO guidance. Python, web UI, 19 tests | Done |
| [IOC extractor](ioc-extractor-python/) | Pulls indicators of compromise out of alerts, emails and web pages, and flags hidden instructions aimed at AI agents. Python, web UI, 41 tests | Done |
| [ATT&CK tagger](attack-tagger-python/) | Suggests MITRE ATT&CK and ATLAS techniques for incident text, with the evidence for each. Handles the v20 renumbering and AI-agent techniques. Python, web UI, 54 tests | Done |
| [Alert SLA timer](alert-sla-timer-python/) | Counts down every alert's deadlines by severity. A P1 opens a major-incident room with a commander, checklist, update clock, the 72-hour ICO clock and an AI-agent kill switch. Python, web UI, 25 tests | Done |
| [Spray simulator](spray-simulator-python/) | Lab only, in memory. Runs four password spray styles (burst, rotating, low and slow, AI-adaptive) against a pretend login service and scores six detections, including the login story and baseline tools. Nothing touches a network. Python, web UI, 10 tests | Done |
| [Obfuscation playground](obfuscation-playground-python/) | Shows six ways commands get disguised (on an allowlist of harmless commands only) and undoes those tricks on any pasted command, step by step, with an obfuscation score. Python, web UI, 10 tests | Done |
| [Scam scenario trainer](social-engineering-python/) | Labelled, fictional scam scenarios for awareness training across email, text, phone, chat and video, with a quiz mode. Hard mode is AI-polished with cloned voices in mind; links can't work and inputs are fixed choices. Python, web UI, 9 tests | Done |
| [LOLBIN mapper](lolbin-mapper-python/) | A field guide to 23 built-in Windows tools attackers borrow, with ATT&CK techniques and misuse patterns. Check a command, or scan process events and see unusual misuse separated from routine admin habits. Python, web UI, 9 tests | Done |
| [Attack path diagrammer](attack-path-python/) | Lab and planning. Build an attacker's route from MITRE ATT&CK v20.1 and ATLAS techniques, see which tools here catch each step and where the gaps are, and export a Navigator layer. Includes a hijacked AI agent path. Python, web UI, 12 tests | Done |
| [Recon lab](recon-lab-python/) | Lab only. Ports, banners, web titles and AI tool servers on this computer or lab machines you list (public addresses always refused), with a built-in fake lab including an open AI tool server offering run_shell. Scanning needs approval in the toolbox. Python, web UI, 10 tests | Done |
| [Privilege discovery](privilege-discovery-python/) | Lab only. Read-only report of what your own account can do on your own computer (admin groups, sudo, privileges, cloud and AI logins, secret-looking variables by name), and what an AI agent running as you inherits. The live check is blocked for AI agents. Python, web UI, 9 tests | Done |
| [Process tree mapper](process-tree-python/) | Builds process trees per machine and highlights odd couples (Office starting shells, WMI starting PowerShell, certutil downloads), never-seen pairs, machine-speed spawning, and AI coding assistants running plugins or download-and-run shells. Python, web UI, 9 tests | Done |
| [New destinations tracker](new-destinations-python/) | Lists where machines connected today for the first time, oddest first: raw IPs, beacons, big uploads, lookalike and random names, and AI services that aren't the approved one. Python, web UI, 10 tests | Done |
| [Service restart monitor](service-restarts-python/) | Learns how often each service restarts, flags crash loops and far-above-normal days, ignores patch nights, and treats security services (EDR, Sysmon, backup, AI guardrails) stopped or left down as serious. Python, web UI, 11 tests | Done |
| [Path anomaly detector](path-anomaly-python/) | Flags system programs away from System32, lookalike names, double extensions and programs or DLLs running from user-writable folders, learning which odd folders are normal installs. Python, web UI, 9 tests | Done |
| [Rare binary detector](rare-binary-python/) | Counts every program by fingerprint across machines and surfaces the odd ones out: rare, new, unsigned, in user-writable folders, or a famous name with the wrong fingerprint. Python, web UI, 10 tests | Done |
| [Command length detector](cmd-length-python/) | Learns each program's usual command length and flags far longer ones, decoding hidden payloads and spotting download-and-run and machine-written chained one-liners. Python, web UI, 10 tests | Done |
| [Login baseline profiler](login-baseline-python/) | Learns each account's normal sign-in hours, places, networks, devices and apps, then scores new sign-ins with reasons. Catches attackers copying the usual hour and tells clockwork automation from people. Python, web UI, 11 tests | Done |
| [False positive explainer](fp-explainer-python/) | Writes a ticket-ready false-positive note with the evidence, what would have made it real and a narrow tuning suggestion, and refuses when the only proof is the alert's own words or the alert talks to AI. Python, web UI, 13 tests | Done |
| [Case evidence correlation](evidence-board-python/) | The detective's pinboard: links evidence from emails, logs, alerts and notes into threads by the people, machines, addresses and files they share, with machine-speed steps, AI agents in the chain and evidence that talks to AI called out. Python, web UI, 13 tests | Done |
| [File activity diff checker](file-diff-python/) | Compares two folder snapshots and flags what matters: mass encryption, ransom notes, start-up scripts, deleted logs, disguised names, and edited AI assistant instruction and MCP config files. Python, web UI, 16 tests | Done |
| [User risk scoring](user-risk-python/) | Scores people, service accounts and AI agents by how likely a takeover is times how much damage it would do, with every point explained and the fixes that remove the most risk. Feeds in the login story builder's verdicts. Python, web UI, 15 tests | Done |
| [Login story builder](login-story-python/) | Turns sign-in records into a plain-English story per account: what normal looked like, how someone got in, and what they did next. Spots password sprays, MFA fatigue, scripted clients, machine-speed actions and notes aimed at AI log summarisers. Python, web UI, 20 tests | Done |
| [Login anomaly detector](login-anomaly-python/) | A starter project in two versions. Version 1 is the brief: 5 failed logins for one user in one clock hour raises an alert. Version 2 adds what that misses: a rolling window, guessed passwords, password spraying, credential stuffing, distributed brute force, MFA fatigue, impossible travel, machine rhythm, low-and-slow pacing and text aimed at AI, grouped into scored incidents with ATT&CK labels. Random logs with an answer key (891 of 892 hidden attacks found across 300, no false alarms) and Entra ID-style exports recognised. Python, web UI, 45 tests | Done |
| [Escalation decision helper](escalation-helper-python/) | Seven questions about an alert become a priority, who to bring in and by when, first steps, what not to do, running clocks (including the ICO's 72 hours) and a ready-to-send message. Machine speed, tricked AI agents and deepfaked leaders change the answer. Python, web UI, 18 tests | Done |
| [Alert triage simulator](alert-triage-simulator-python/) | A practice shift of synthetic alerts: run checks against a ticking clock, weigh an AI copilot that can be fooled, then close, escalate or contain. Some alerts are written to talk an AI into closing them. Python, web UI, 27 tests | Done |
| [Alert noise filter](alert-noise-filter-python/) | Cuts false alarms without cutting a hole: groups duplicates, suggests narrow, expiring suppressions tested on past alerts, refuses to silence AI-related or machine-speed patterns, and shows what switching rules off would have hidden. Python, web UI, 18 tests | Done |
| [SOC metrics](soc-metrics-python/) | The morning numbers measured against AI-speed attackers: response time versus the 29-minute breakout, night-time slowdown, machine-speed bursts, noisy rules. CSV or alert queue in, dashboard and Markdown report out. Python, web UI, 20 tests | Done |
| [Shift handoff](shift-handoff-python/) | Writes the end-of-shift briefing from the alert queue, incidents, allowlist and AI agent activity, blocks unsafe handovers, and exports injection-safe Markdown with a tamper-evident fingerprint. Python, web UI, 16 tests | Done |
| [Allowlist manager](known-good-allowlist-python/) | Keeps known-good IPs, domains, files and accounts, each with an owner, reason and expiry, and checks every new entry for the blind spots attackers use, including AI services and lookalike domains. Python, web UI, 40 tests | Done |
| [File integrity checker](file-integrity-checker-powershell/) | Takes a hash baseline of files and reports later changes. Cross-platform PowerShell | Done |
| [Secure password generator](secure-password-generator-powershell/) | Generates passwords with a cryptographically secure random generator and an entropy-based strength estimate. Cross-platform PowerShell | Done |

## Cloud

| Tool | What it does | Status |
|---|---|---|
| [Azure misconfiguration checker](azure-misconfig-python/) | Reads an Azure export (ARM template) and finds remote access and databases open to the internet, public storage, weak encryption settings, Azure OpenAI keys usable from anywhere and admins without MFA; joins them into attack paths, gives an Azure CLI fix for each and shows the score with every fix applied. Python, web UI, 24 tests | Done |
| [Secrets scanner](secrets-scanner-python/) | Finds passwords, API keys, tokens and private keys in code, config, logs, AI assistant settings and Git history by shape, context and randomness; masks every value, leaves placeholders and decoys alone with a reason, flags committed `.env` files and text asking an AI to reveal secrets, and says what to revoke first. Python, web UI, 33 tests | Done |

## Email

| Tool | What it does | Status |
|---|---|---|
| [Phishing email analyser](phishing-analyser-python/) | Reads a raw email and explains whether it's phishing: SPF, DKIM and DMARC results and lookalike sender domains, lying display names and reply-to tricks, links whose text shows one address and goes to another, risky attachments, what it pushes you to do (passwords, new bank details, secrecy, QR codes) and hidden text aimed at AI assistants. Ignores grammar on purpose. Python, web UI, 37 tests | Done |
| [Summary laundering checker](summary-laundering-python/) | Traces every claim in an AI's summary back to its source: the message on screen, hidden or invisible text, the plain-text copy, or a forged older message in the thread. Shows what you see next to what the AI reads, and makes a safe copy to give an AI. Python, web UI, 25 tests | Done |
| [Email threat benchmark](email-benchmark-python/) | An exam for email detectors, inspired by BITE with our own made-up emails: 20 attacks, each paired with an honest lookalike, scored only when both are judged right. A practice half and an untouched exam half show how much a detector has memorised (the analyser above: 10/10 on practice, 4/10 on the exam). Take it yourself or test an AI. Python, web UI, 19 tests | Done |

## Secure the AI

The newest stage: attacking and defending the AI agents themselves.

| Tool | What it does | Status |
| --- | --- | --- |
| [AI security auditor](ai-auditor-python/) | The capstone. An MOT for AI systems: reads a description, picks each next check from what it has just found, runs the MCP scanner, secrets scanner, agent firewall, agent monitor and IOC extractor on it, then gives a pass or fail sheet, attack stories and fixes in order. Rule-based, read-only, and it can't be talked round by the evidence. Python, web UI, 26 tests | Done |
| [AI red team](ai-redteam-python/) | 50 synthetic prompt-injection attacks (reworded, fake system messages, encodings, look-alike letters, other languages, split text, tool and data-theft requests), a frozen hold-out set and harmless controls, run against the analyst agent. The injection scanner went from catching 11/50 to 50/50, the hold-out from 2/15 to 9/15, and false alarms from 2/15 to 0/15. Each attack goal is tried against the guardrails, and a real model can be attacked locally. Python, web UI, 18 tests | Done |
| [MCP server scanner](mcp-scanner-python/) | Checks what an MCP server tells an AI before you plug it in: hidden instructions in tool descriptions, sensitive-file requests, side-channel fields, hidden powers, false read-only labels, lookalike and shadowed tool names, rug pulls, and risky Claude Desktop config entries. Includes a harmless poisoned lab server. Static: never runs the server's tools. Python, web UI, 19 tests | Done |
| [Agent behaviour monitor](agent-monitor-python/) | Learns an AI agent's normal from the toolbox audit log and flags hijack signs: a change requested right after risky output, machine-speed bursts, first-time tools, probing blocked tools, fuzzed inputs, odd hours and rubber-stamped approvals, with an 'AI system compromised' playbook. Also added a warning to the toolbox's approval card when a request follows risky output. Python, web UI, 13 tests | Done |
| [Training data poisoning lab](data-poisoning-python/) | Poisons a spam filter's training data two ways (phishing relabelled 'safe' through the feedback button, and a hidden backdoor: phishing emails carrying a trigger phrase, labelled safe), shows accuracy barely moves while the trigger lets phishing through, then audits the data with a cross-check, a trigger hunt and a provenance view, and retrains without the flagged rows. Python, web UI, 19 tests | Done |
| [AI agent firewall](agent-firewall-python/) | Stops indirect prompt injection: orders hidden in an email, web page or document (white text, HTML comments, invisible characters, base64, or plain business wording). Scans and labels the content, blocks any risky action whose recipient, web address or payee came from the content, holds the rest for a person and logs every decision. The same gullible agent runs with the firewall off and on: 5 attacks do harm without it, none with it, including one the scanner misses, and the honest control is never blocked. Python, web UI, 21 tests | Done |

**[Warden, a playable comic](https://shahalamin-ldn.github.io/secops/warden/)** tells the same story for everyone else: four made-up villains, each based on a real incident, fight the toolbox's owl. The tools above decide who wins, and he doesn't always. Code in [site/warden](site/warden).

The [threat model](toolbox/docs/threat-model.md) of the analyst agent sets out what this stage is for: 16 threats mapped to the OWASP Top 10 for LLM Applications 2026 and MITRE ATLAS, with the defence, status and proof for each. It's also on the website as an [interactive diagram](https://shahalamin-ldn.github.io/secops/threat-model/). The [AI system card](toolbox/docs/system-card.md) ([web version](https://shahalamin-ldn.github.io/secops/system-card/)) summarises the agent for a security lead or risk reviewer: intended use, human oversight, evaluation, known risks, and how it maps to the EU AI Act and the UK AI Cyber Security Code of Practice.

## Analyst agent

`python -m toolbox.mcp` makes the toolbox an MCP server, so an AI app such as Claude Desktop can work a case as a tier-1 analyst using all the tools. It goes through the same gateway rules as any agent. Every result is labelled as untrusted and checked for prompt injection, and the number of calls is capped. Setup, guardrails and manual test scenarios: [toolbox/docs/agent.md](toolbox/docs/agent.md).

## Automatic checks

Every push and pull request runs [`scripts/check.py`](scripts/check.py) on GitHub Actions, on Python 3.11 and 3.13: every tool's test suite (more than 850 tests), then the AI red-team score gate, which fails if the injection scanner catches fewer attacks or raises more false alarms than the saved results. The run's page shows a table of each suite and the red-team scores. The workflow is hardened: actions pinned to exact commits, a read-only token that isn't kept on disk, no secrets and no third-party packages. Run the same checks locally with `python scripts/check.py`.

## Showcase website

**https://shahalamin-ldn.github.io/secops/** runs 41 of the tools live in your browser: the tools' real Python code runs client-side through [Pyodide](https://pyodide.org), on the same synthetic sample data, with no server behind it. The site uses a green-screen terminal theme; pages that attack something (the lab tools and the AI red team) turn red. When a tool's own result comes back high-risk, a red siren flashes and Warden, the owl in the corner, raises the alarm until a person acknowledges it. The siren only reads results; it never changes what a tool decides. Theme, siren and Warden's behaviour are website-only (`site/terminal.css`, `site/siren.js`, `site/warden-life.js`); the tools' local pages are unchanged. Every tool page has a **Study guide** button that opens a plain-English guide to the tool: an analogy, how it works, words to know, the AI-agent angle, its limits, things to try and questions to check yourself. The guides are each tool's `STUDY.md`, so they read on GitHub too. Rebuild it with `python site/build.py` (it writes `docs/`, which GitHub Pages serves).

## Next up

All 28 original projects are built, the showcase website is live, and 12 more tools have followed in the Cloud, Email, Detect and Secure the AI sections, ending with the AI security auditor. The next real step is running the AI red team against a live AI model. Every change is now checked automatically (see Automatic checks).

## Look and feel

One type system across every tool, stored in [shared/fonts](shared/fonts/) so nothing loads from the internet: Martian Mono for headings, IBM Plex Sans for reading, Commit Mono for IDs, hashes and clocks. All under the SIL Open Font Licence.

## Ground rules

- Defensive first. Anything offensive runs only against a fake local lab I control.
- Synthetic data only.
- Every claim about real-world attacks links to its source.
