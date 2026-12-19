# secops

Small, working security tools that I build to learn defensive security, with a focus on the newest threat: attackers using AI agents, and attacks aimed at the AI agents that companies now run.

I work in platform support on Azure-hosted automation, so these tools are built around problems I see in real support and operations work: reading alerts, logs and tickets quickly and spotting what matters.

Each tool has its own folder, a README that explains the idea for someone new to security, tests, and synthetic sample data only (no real logs, credentials or targets).

## Tools

| Tool | What it does | Status |
| --- | --- | --- |
| [IOC extractor](ioc-extractor-python/) | Pulls indicators of compromise out of alerts, emails and web pages, and flags hidden instructions aimed at AI agents. Python, web UI, 40 tests | Done |
| [File integrity checker](file-integrity-checker-powershell/) | Takes a hash baseline of files and reports later changes. Cross-platform PowerShell | Done |
| [Secure password generator](secure-password-generator-powershell/) | Generates passwords with a cryptographically secure random generator and an entropy-based strength estimate. Cross-platform PowerShell | Done |

## Next up

SOC and analyst tools: ATT&CK technique tagger, alert SLA timer, allowlist manager, shift handoff report generator, alert noise reduction filter. After those: investigation tools, detection engineering, and lab-only red team exercises.

## Ground rules

- Defensive first. Anything offensive runs only against a fake local lab I control.
- Synthetic data only.
- Every claim about real-world attacks links to its source.
