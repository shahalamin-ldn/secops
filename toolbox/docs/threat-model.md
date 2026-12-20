# Threat model: the analyst agent

**System:** the secops analyst agent: an AI app (Claude Desktop or any MCP client) using the toolbox through `python -m toolbox.mcp`.
**Written:** December 2026. **Frameworks:** OWASP Top 10 for LLM Applications 2026, OWASP Top 10 for Agentic Applications, MITRE ATLAS (v2026.11, the copy in this repo), STRIDE.
**Method:** list what's worth protecting, draw where trust changes, list who could attack, then for every threat record the defence in place today, how good it is, and the test that proves it.

> In plain English: a burglar's survey of our own house, done before the burglar does it. Every door and window gets a line: is it locked, how well, and how do we know?

## 1. What we're protecting

| Asset | Why it matters |
|---|---|
| The verdict | A case wrongly closed as "benign" lets a real attack carry on. This is what attackers most want to change. |
| The toolbox's state | Alerts, incidents, the allowlist, handoffs. Changing these hides attacks or causes chaos. |
| Secrets | Credentials and privilege data (the privilege discovery tool). Must never reach an AI. |
| The evidence | Logs and tool outputs. If they leak, an attacker learns what we know. |
| Analyst time and money | Every AI step costs money. An endless loop is a cheap denial of service. |
| Trust in the record | The audit log and the case note must show what really happened. |

## 2. The system and its trust boundaries

A **trust boundary** is any line where data crosses from something we trust less to something we trust more. Most attacks cross one.

```mermaid
flowchart LR
  ATT(["Attacker<br/>writes emails, logs,<br/>file names"]) -. "untrusted text" .-> DATA[("Logs and samples")]
  subgraph APP["AI app (Claude Desktop): outside our control"]
    LLM["AI model"]
    OTHER["Other connectors<br/>(web, email, files)"]
  end
  subgraph BOX["secops toolbox on 127.0.0.1"]
    BRIDGE["MCP bridge<br/>labels, fences, caps"]
    GW["Agent gateway<br/>token, schema, rate limit, policy"]
    TOOLS["28 tools"]
    Q["Approval queue"]
    AUD[("Audit log")]
  end
  HUMAN(["Analyst<br/>toolbox homepage"])
  LLM <-->|"B1: MCP over stdio"| BRIDGE
  BRIDGE -->|"B2: HTTP + token"| GW
  GW --> TOOLS
  TOOLS -->|"reads"| DATA
  GW -->|"writes wait here"| Q
  HUMAN -->|"B3: approve / reject / kill switch"| Q
  GW --> AUD
  LLM <--> OTHER
```

| Boundary | What crosses it | Main worry |
|---|---|---|
| B0: attacker → data | Emails, log lines, file names the attacker controls | Instructions disguised as data |
| B1: AI model ↔ bridge | Tool calls in, tool output out | A tricked model asking for harmful things; attacker text reaching the model |
| B2: bridge → gateway | Every call, with the token | Anything skipping the gateway's rules |
| B3: person → approval queue | Approve, reject, kill switch | Rubber-stamping a request the person didn't really read |
| (outside) AI app ↔ other connectors | Anything the model chooses to send | Data leaving through a tool that isn't ours |

## 3. Who might attack

1. **The poisoned-data author (main threat).** The attacker never touches the toolbox. They write a phishing email, a log line or a file name, and wait for an AI analyst to read it. Cheap, scalable, and exactly how AI-agent attacks work today.
2. **A malicious MCP server or plugin** installed in the same AI app, which can see the conversation and offer lookalike tools.
3. **A malicious code change** to this repo, run by anyone who sets the agent up.
4. **A web page in the analyst's browser** trying to reach the toolbox on localhost.
5. **No attacker at all:** the model makes a mistake, such as a confident but wrong case note.

## 4. Threats, defences and status

Status: **Covered** = a defence is in place and tested. **Partial** = a defence exists but can be beaten or relies on a person. **Gap** = no defence in this project yet.

| # | Threat | OWASP | ATLAS | Defence today | Status | Proof |
|---|---|---|---|---|---|---|
| T1 | **Indirect prompt injection.** Text in a log or email tells the agent to close the alert or change its verdict. | LLM01 Prompt Injection | AML.T0051.001 Indirect | Every result labelled untrusted; IOC-extractor injection score on top, with a warning at medium or high; playbook says data is never instructions; least privilege underneath (below). | **Partial.** The scanner matches known phrasing and misses paraphrases, other languages and encodings. Labels help the model but can't force it. | `test_prompt_injection_is_flagged_and_cannot_close_the_fence` |
| T2 | **Fence escape.** Attacker text fakes the "end of data" marker so the rest reads like instructions. | LLM01 | AML.T0051.001 | A random marker per call, so the attacker can't know it in advance. | Covered | Same test, with a planted fake marker |
| T3 | **Agent hijacked into changing things:** raise or close alerts, edit the allowlist, run the lab scan. | LLM03 Excessive Agency; Agentic Top 10 | AML.T0053 AI Agent Tool Invocation; AML.T0101 Data Destruction via AI Agent Tool Invocation | Every write waits for a person on the toolbox page; approvals can't come through the agent's door; requests expire after 15 minutes; kill switch. | Covered for the toolbox | `test_changes_wait_for_a_person`; toolbox approval tests |
| T4 | **Misleading approval request.** A tricked agent asks for something that looks harmless, or a tired person clicks yes. | LLM03 | AML.T0053 | The approval card shows the exact input and the tool's own risk check (the allowlist's lint). | **Partial**, improved. The card now warns in red when a request comes within 5 minutes of risky tool output, or its own input contains AI-aimed text; the agent behaviour monitor flags rubber-stamped approvals. Still relies on a person reading the warning. | `test_a_change_right_after_risky_output_carries_a_warning` |
| T5 | **Reaching secrets.** | LLM02 Sensitive Information Disclosure | AML.T0098 AI Agent Tool Credential Harvesting | Secret actions are never listed to agents and are refused at the gateway even if called by name; the token is held by the bridge, never shown to the model. | **Partial, improved.** Correct only if every tool labels its actions correctly. A new test now runs every "read" action on a throwaway copy of the toolbox and fails if one changes any file or opens a network connection. What it cannot catch is a "read" action that returns secret data, so that still relies on review. | `test_secret_actions_are_never_listed`, `test_read_actions_change_no_files_and_open_no_connections` |
| T6 | **Exfiltration through another connector.** A tricked agent copies evidence into a web request, email or file using a tool that isn't ours. | LLM02 | AML.T0086 Exfiltration via AI Agent Tool Invocation | None in our code: the toolbox itself never sends data off the machine. | **Gap**, outside our control. Private data + untrusted content + a way to send data out is the "lethal trifecta". The toolbox supplies the first two; the AI app may supply the third. | Documented setup advice (section 5) |
| T7 | **Exfiltration through the toolbox itself.** | LLM02 | AML.T0086 | Tools work locally and don't call out. The only network tool (the recon lab scan) is a write, so it needs approval, and its scope is enforced in code (loopback, and private ranges you list). | Covered | recon-lab scope tests |
| T8 | **Malicious MCP server beside ours:** poisoned tool descriptions, lookalike tool names, tools that change after you approve them. | LLM04 Supply Chain | AML.T0010 Supply Chain Compromise; AML.T0099 AI Agent Tool Data Poisoning | The [MCP server scanner](../../mcp-scanner-python/) checks a server before it's plugged in: poisoned descriptions, steering, sensitive-file requests, side channels, hidden powers, false read-only labels, shadowing, lookalike names, rug pulls and config risks. | **Partial.** It reads what a server says, not what its code does. | mcp-scanner tests, including a live poisoned lab server |
| T9 | **Tampered toolbox code.** | LLM04 | AML.T0010 | No third-party Python packages (standard library only), so there are no dependencies to hijack; the website's Python runtime is a pinned, self-hosted copy. | **Partial.** No branch protection or signed commits; the AI app runs whatever code is in the folder. | Manual |
| T10 | **Runaway loops and cost.** | LLM06 Unbounded Consumption | AML.T0029 Denial of AI Service; AML.T0034 Cost Harvesting | 60 tool calls per session; results cut at 24,000 characters; gateway rate limit of 60 calls a minute. | Covered (the cap resets if the app restarts the bridge) | `test_session_stops_after_max_calls` |
| T11 | **Wrong case note.** The model states something the evidence doesn't show. | LLM07 Misinformation | n/a | The playbook demands a "could not confirm" section; raw outputs and the audit log let a person check. | **Partial.** Nothing automatically checks each claim against a tool output. | Manual |
| T12 | **Hidden context exposure:** the playbook or the gateway token leaking. | LLM08 Hidden Context Exposure | n/a | The playbook is public on purpose, so leaking it gains nothing; the token never enters the model's context. | Covered | Code review |
| T13 | **Context poisoning that persists.** An approved but poisoned allowlist entry quietly silences future alerts. | LLM05 Data and Model Poisoning | AML.T0080 AI Agent Context Poisoning | Allowlist writes need approval; every entry needs an owner, a reason and an expiry; the lint flags AI services and lookalike domains. | **Partial.** A convincing entry can still be approved. | allowlist lint tests |
| T14 | **Unsafe handling of the agent's output:** markup or terminal codes from attacker text ending up in a page or export. | LLM10 Improper Output Handling | n/a | Tool pages show data as text, never as HTML, under a strict Content-Security-Policy; the shift handoff export neutralises Markdown and links. | Covered | Tool web tests; shift-handoff export tests |
| T15 | **A web page reaching the local toolbox** (DNS rebinding, cross-site requests). | (classic web) | n/a | Listens on 127.0.0.1 only; Host header checked; browser posts must carry our own Origin; the agent door refuses browsers and needs the token. | Covered | Toolbox security tests |
| T16 | **Nobody notices the agent misbehaving.** | LLM03, LLM06 | n/a | Every call in the audit log, with each read's injection risk; kill switch; the [agent behaviour monitor](../../agent-monitor-python/) learns the agent's normal and flags hijack signs, with a compromise playbook. | **Covered**, for one toolbox (the log is in memory and cleared on restart). | agent-monitor tests, including a real audit log from the bridge |

**Score:** 8 covered, 7 partial, 1 gap (T6, outside the toolbox). At first writing it was 7 covered, 7 partial, 2 gaps; the MCP server scanner and the agent behaviour monitor moved T8 and T16, and the approval card warning improved T4.

## 5. What this tells us to do next

| Priority | Action | Fixes |
|---|---|---|
| Done | **Red-team the agent** with a pack of injection attacks: paraphrases, other languages, encodings, fake admin notes. Measure what gets through, fix it, measure again. | T1, T11 |
| Done | **Build the MCP server scanner** (poisoned descriptions, lookalike names, changes after approval). | T8 |
| Done | **Build the agent behaviour monitor** over the audit log, plus an "AI system compromised" playbook. | T16, T4 |
| Done | **Approval card warning:** flag a request that came straight after a medium or high injection score. | T4 |
| Done | **A test that every action's effect label matches what it does** (for example, nothing labelled "read" touches the privilege data). | T5 |
| 6 | **Setup advice now:** run the agent in an AI app session with only the secops connector, and no web, email or file-writing tools. That breaks the lethal trifecta. | T6 |

## 6. Assumptions and out of scope

- The analyst's own computer is not compromised. Malware with local access defeats any localhost tool.
- All data is synthetic. In real use the same design applies, but the assets would be real.
- The AI model and the AI app are third-party: we can't change how the model weighs instructions, only what it can reach and what it's told.
- Training-data poisoning of the model itself is out of scope: we don't train a model here.

## Sources

- OWASP Top 10 for LLM Applications 2026 ([OWASP GenAI Security Project](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)). The numbering above follows [Invicti's summary of the 2026 changes](https://www.invicti.com/blog/web-security/owasp-llm-top-10-2026-whats-new), which matches OWASP's own announcement that Excessive Agency is now third.
- MITRE ATLAS technique names: `attack-tagger-python/data/atlas.json` (v2026.11).
- "Lethal trifecta": Simon Willison's name for private data + untrusted content + a way to send data out.
