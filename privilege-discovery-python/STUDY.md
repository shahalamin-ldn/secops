# Study guide: Privilege discovery script

## In one sentence

A read-only report of what your own account can do on your own computer, which are the first questions an attacker asks after getting in.

## The analogy

Checking your own keyring before a burglar does. If someone pickpocketed you, which doors could they open? The car, the house, the office, the safe? Better to know, and take a few keys off the ring.

## How it works

1. **Runs the same harmless commands an attacker runs first:** `whoami /all` on Windows; `id -Gn` and `sudo -n -l` on Linux and macOS (it never asks for a password).
2. **Looks for files that exist, without reading them:** cloud logins, SSH keys, Git and npm tokens, AI coding agent settings and MCP configs.
3. **Lists environment variables whose names look like secrets.** Names only, never values.
4. **Checks for folders on your PATH you can write to**, where a planted program could be run by others.
5. **Explains each item** in plain words and maps it to ATT&CK.

## Words to know

- **Privilege:** what an account is allowed to do.
- **Admin / sudo:** the right to change anything on the computer.
- **Privilege escalation:** going from limited access to more.
- **Environment variable:** a named setting programs can read, sometimes holding secrets.
- **PATH:** the list of folders the computer searches for programs.
- **Discovery:** the attacker's step of finding out what they can reach.

## The AI-agent angle

- The report ends with **"What an AI agent running as you could do"**. A coding assistant or MCP server you install runs as you: it inherits your admin groups, passwordless sudo, cloud logins and every secret in your environment.
- One prompt injection in a file it reads could become a command run with all of that.
- The fix: give agents their own low-privilege account or container, approve risky actions, keep long-lived keys out of your environment.
- In the toolbox, the live check is blocked for AI agents: mapping privileges is exactly what an attacker's agent would do first.

## Its limits

- It reports; it never tries the privileges it finds.
- Domain-wide rights aren't checked.
- On the website, only the sample report is available.

## Try it

1. Press **Show a sample report** and read the developer laptop's results.
2. Read "What an AI agent running as you could do". Which item worries you most?
3. If you run it locally, press **Check this computer** on your own machine.

## Check yourself

Q: Why run an attacker's first commands on your own machine?
A: To learn what an attacker would find, and fix it before they do.

Q: Why does an AI coding assistant inherit your privileges?
A: It runs as your account, so it can do anything you can.

Q: Why is the live check blocked for AI agents in the toolbox?
A: Mapping an account's privileges is exactly what an attacker's agent would do first.
