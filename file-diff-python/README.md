# File activity diff checker

Compare two snapshots of a folder and see what was added, changed, deleted or renamed, with the changes that matter pulled to the top.

![The sample: a finance share after a bad night](docs/screenshot.png)

## The 60-second explanation

- **A snapshot** is a list of every file with its size, SHA-256 fingerprint and modified time. `python diffcheck.py snapshot <folder>` makes one. It only reads files and doesn't follow shortcuts (symlinks).
- **Compare two snapshots** and every file is sorted into added, changed, deleted or renamed. A rename is spotted when a file vanishes and an identical fingerprint appears somewhere else.
- **The changes that matter go first**, each with a plain reason:

| Flag | What it catches |
| --- | --- |
| Encrypted | A file deleted and the same name plus `.lck`, `.locked`, `.encrypted` and so on added: ransomware's signature |
| Ransom note | A new `README_RESTORE...txt`, `HOW_TO_DECRYPT...html` and similar |
| Machine speed | 50 or more files changed inside 5 minutes |
| Start-up | New or changed files that run automatically: Startup folders, cron, LaunchAgents, systemd, shell profiles |
| Secrets | `authorized_keys`, SSH keys, `.aws/credentials`, `.env` and similar changed |
| Log deleted | Attackers delete logs to cover their tracks |
| Hidden characters | Right-to-left and invisible characters that make `exe` look like `pdf`. The real name is shown with them spelled out |
| AI config | See below |

## The AI angle

AI coding assistants read instruction files and tool configs from the project folder: `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`, `mcp.json`, `claude_desktop_config.json`. Edit one, and the developer's own AI starts following the attacker's instructions, or trusts a tool server the attacker runs. These files look harmless to a human glance, so any change to them is flagged.

The machine-speed check matters for the same reason: 81 files encrypted in 180 seconds is a program, not a person.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                                        # web page at http://127.0.0.1:8776
python diffcheck.py snapshot ./share > before.csv      # read-only fingerprinting
python diffcheck.py compare before.csv after.csv
python diffcheck.py sample
python -m unittest discover -s tests
```

It saves nothing. In the toolbox both actions are read-only.

## Limits

- **Two moments, nothing in between.** A file created and deleted between snapshots is invisible. Real-time file monitoring (like Sysmon or auditd) fills that gap.
- **Modified times can be faked**, so the machine-speed check is a hint, not proof.
- **Fingerprints prove a change, not who made it.** Pair it with the logs.
- **The sample is synthetic**, with each trick planted on purpose.
