# secops toolbox

One local homepage for every tool in this repo, laid out along the path an alert takes. It also sets the rules an AI agent would have to follow to use the tools.

![The alert path animation](docs/alert-path.gif)

![The toolbox homepage](docs/screenshot.png)

## The 60-second explanation

- **A workbench, not a drawer.** Each tool still works on its own. The toolbox puts them all behind one address, grouped by the stage of an analyst's day they help with: harden, detect, triage, investigate, report, and test in the lab.
- **Every tool has an ID card** (`tool.json`): what it does, its stage, and what each action does: **read** (only looks), **write** (changes something) or **secret** (creates or shows secrets). The homepage and the agent rules are both built from these cards. A new tool is a new folder with a card, nothing else.
- **Dark by default**, with a light/dark switch that the tools opened from it follow too.
- **Live, not decoration.** On load, the page runs each tool's built-in self-test and lights up its point on the map. The moving dot is an alert travelling from Detect to Report. Each stage lights its working tools as the dot arrives.
- **Built for an agent, safely.** Attackers already run AI agents that call tools through the Model Context Protocol (MCP). Companies are starting to do the same for defence. The interesting question is what an agent should not be able to do. The answers here are below.

## The agent rules

| Action type | Agent may... | Why |
| --- | --- | --- |
| read | run it | It only analyses the text it is given |
| write | only with a person's approval each time | It changes something |
| secret | never, and is never shown it | Anything an agent sees can end up in its model's context, logs or replies |
| tool with no gateway connection | never, and is never shown it | It has not been wired up and checked yet |

How it is enforced:

- **Closed by default.** The agent gateway only opens with `--agent-gateway`.
- **Token.** A random token is printed at start-up and changes every run. Wrong tokens are refused and logged.
- **Not for web pages.** Requests carrying a browser Origin are refused, so a web page you visit cannot drive it.
- **Input checks.** Input is checked against the tool's declared schema before anything runs; unknown fields are refused.
- **Rate limit.** At most 60 calls a minute.
- **Untrusted output.** Every reply is marked untrusted and scanned with the IOC extractor's prompt-injection checks. That matters because a tool analysing a hostile email is exactly how an agent would meet a prompt injection.
- **Audit log.** Every call, by a person or an agent, goes in the log. It records the call, never the text that was analysed.

The agent-facing tool list uses the same shape as MCP's `tools/list`, with `readOnlyHint` annotations.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install. From the repo folder:

```bash
python -m toolbox                    # homepage at http://127.0.0.1:8700
python -m toolbox --agent-gateway    # also open the agent gateway (prints a token)
python -m toolbox --list             # tools and their agent rules
python -m toolbox --describe         # the tool list an agent would see
python -m unittest discover -s toolbox/tests
```

An agent call looks like this:

```bash
curl -X POST http://127.0.0.1:8700/agent/call \
  -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
  -d '{"tool": "attack_tagger_tag", "input": {"text": "They ran mimikatz"}}'
```

## Limits

- No AI agent is connected yet. The gateway, rules and log are built and tested; plugging in an agent (for example through a small MCP bridge) is a later step.
- The approval step for write actions is a refusal for now. No tool writes anything yet. The first one will be the allowlist manager (#25), and the approval screen comes with it.
- The gateway is a policy checkpoint, not a sandbox. A real agent should run somewhere it can only reach the gateway (for example a container with no other network access). Otherwise it could call the tools' browser endpoints directly.
- The two PowerShell tools are shown with run instructions but are not connected. PowerShell is not always installed, and they would need a wrapper and their own tests first.
- The audit log is kept in memory and cleared when the toolbox stops.
