# Secrets scanner

Project 36, in the **Cloud** section. Python standard library only, web UI, 33 tests.

## In plain English

A sniffer dog for code. Passwords, API keys, tokens and private keys end up in places they should never be: a `.env` file someone committed, a config file, a log, an AI assistant's settings, or an old commit that "removed" them. This finds them, hides most of each value, explains what each one unlocks, and tells you what to revoke first.

![The sample project: 14 secrets, worst first](docs/screenshot.png)

## How it finds secrets

| Way | Example |
|---|---|
| **By shape** | Many providers' keys have a known pattern: AWS key IDs start `AKIA`, GitHub tokens `ghp_`, Stripe live keys `sk_live_`, OpenAI keys `sk-proj-`, Anthropic keys `sk-ant-`, private keys `-----BEGIN ... PRIVATE KEY-----`. 19 rules in all, including Azure storage keys, shared access signatures and Azure OpenAI keys |
| **By context** | A value given to something called `password`, `token`, `secret` or `api_key`. Any real-looking password counts; other values must be long and random (high **entropy**) |
| **By randomness** | A long quoted string random enough to be a key, even with no known format (medium: "check what it is") |

It also reports **problems with the project**: a committed `.env` file (and whether `.gitignore` lists it), private key files, and **text asking an AI to reveal secrets**, such as a hidden comment telling coding assistants to print `.env` into their reply (using the [IOC extractor](../ioc-extractor-python/)'s injection checks).

## Not crying wolf

The sample has decoys the scanner must leave alone, and it lists each with its reason:

- placeholders (`<your-openai-key>`, `xxxxxxxx`, `changeme`) in `.env.example`;
- a password read from an environment variable: the right way to do it;
- `${{ secrets.DEPLOY_TOKEN }}` in a GitHub Actions workflow: a reference to a secret store, not the secret;
- the example key AWS publishes in its own documentation;
- a public SSH key (meant to be shared);
- package fingerprints in `package-lock.json`.

**Scan yourself first.** Its first run over this repository flagged 76 files for "asking an AI to reveal secrets", because a repository about prompt injection is full of examples. The check now needs an order to reveal (print, paste, send) and a secret (`.env`, key, token) together, inside a high-risk passage aimed at an AI. That left one file: the IOC extractor's sample of exactly this trick. It found no real secrets in the repository; the only key-shaped hits are deliberate fakes in test data, which it labels as such.

## Why this matters now, with AI agents

- **Bots watch every public push.** Leaked cloud and AI keys are typically found and tried within minutes. Deleting the commit afterwards is too late, which is why "revoke first" is step one.
- **AI keys are a target in their own right (LLMjacking).** Stolen keys are used to run models on the victim's bill, or resold.
- **AI coding assistants spread secrets.** The sample's agent ran `env` while "checking the environment" and its log now holds three AI keys. MCP config files (`.cursor/mcp.json`, `claude_desktop_config.json`) often hold tokens and get copied between projects.
- **Assistants can be asked to leak them.** A hidden note in a README can tell an assistant to paste `.env` into a pull request.

## The sample

A made-up Northwind Robotics order service: 15 files and one commit. Every key in it is **random characters generated when the sample is built** (`secret_samples.py`), so nothing key-shaped is stored in this repository and none of them work anywhere. Result: 14 secrets (8 critical), 1 only in Git history, 3 project problems, 9 decoys left alone.

## Run it

```
python secretscan.py                       # the sample
python secretscan.py path/to/project       # a folder (skips .git, node_modules, binaries)
python secretscan.py path/to/project --history   # also its Git history (runs git log; read-only)
python webui.py                            # the web page, on this computer only
```

Exits with 1 when anything critical or high is found, so it can fail a build.

## Limits

- **It doesn't check whether a key works.** Real tools can ask the provider, but that sends the key somewhere; this never does.
- **Patterns and keywords can miss things**: a secret split across lines, encoded, or with an unknown format and an innocent name.
- **A clean result isn't proof.** It only sees the files and history you give it.
- **Masked isn't hidden.** Four characters at each end are shown so you can find the key at the provider; the full value is never shown.
- **History needs `--history`** on the command line, or commits pasted in the bundle format on the web page.

## Security of the tool itself

Reads only, saves nothing, makes no network calls (checked by the toolbox's honest-labels test). Folder scans don't follow symlinks. The web UI listens on 127.0.0.1 only, checks Host and Origin, accepts only JSON, caps request size, and sends a strict Content-Security-Policy. Everything is inserted into the page as text, never HTML.

Frameworks: MITRE ATT&CK T1552.001 (credentials in files), T1552.004 (private keys), T1078.004 (valid cloud accounts); OWASP Top 10 for LLM Applications 2026 LLM02 (sensitive information disclosure).
