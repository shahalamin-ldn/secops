# Privilege discovery (your own machine)

A read-only report of what your own account can do on your own computer. These are the first questions an attacker asks after getting in, so it's worth knowing the answers before they do.

![The sample report for a developer laptop](docs/screenshot.png)

## The 60-second explanation

- **Runs the same harmless commands an attacker runs first:** `whoami /all` on Windows; `id -Gn` and `sudo -n -l` on Linux and macOS (`-n` means it never asks for a password).
- **Looks for files that exist, without reading them:** cloud logins (AWS, Azure, Google Cloud, Kubernetes), SSH keys, Git and npm tokens, and AI coding agent settings and MCP configs.
- **Lists environment variables whose names look like secrets.** Names only; values are never read into the report.
- **Checks for folders on your PATH that you can write to** outside your home folder: a place to plant a program others will run.
- **Explains each item** in plain words and maps it to ATT&CK.

**Rules it keeps:** read-only, changes nothing, never prints a secret's value, and only looks at the computer it runs on.

## The AI angle

The report ends with **"What an AI agent running as you could do"**. A coding assistant or MCP tool server you install runs as you: it inherits your admin groups, your passwordless sudo rule, your cloud logins and every secret in your environment. One prompt injection in a file, web page or ticket it reads could become a command run with all of that. The fix: give agents their own low-privilege account or a container, approve risky actions, and keep long-lived keys out of your environment.

**In the toolbox, the live check is blocked for AI agents** (its effect is `secret`). Mapping an account's privileges is exactly what an attacker's agent would do first, so only a person can press "Check this computer". The sample report is open to everyone.

## Run it

```bash
python webui.py                 # web page at http://127.0.0.1:8786
python privs.py                 # check this computer in the terminal
python privs.py --save me.json  # save the facts (no secret values) to open in the page
python privs.py --sample
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13 on Linux; the Windows parsing of `whoami /all` is untested on a real Windows machine).

## Limits

- **It reports, it doesn't exploit.** It won't try any of the privileges it finds.
- **Domain rights aren't checked.** It sees local groups and the groups in your Windows token, not what those groups can do across the network.
- **The secret-name pattern is broad** and flags harmless names too (anything with "key" or "session").
