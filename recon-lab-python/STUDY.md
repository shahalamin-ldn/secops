# Study guide: Recon automation tool (own lab)

## In one sentence

It checks which network doors are open on your own lab machines, reads what each service says about itself, and writes up what an attacker would notice.

## The analogy

A security guard walking round your own building at night, trying every door and window and noting which ones are unlocked and what's written on each door's sign. They only walk round **your** building: never the neighbours'.

## How it works

1. **Check TCP ports** (at most 64, slowed down on purpose).
2. **Read each open door:** the greeting a service sends (its banner), a web page's title and server header, and whether it's an AI tool server that lists its tools to anyone.
3. **Write up what matters:** old software versions, versions given away, login pages over plain HTTP, AI tool servers that answer anyone.
4. **Scope is enforced in code:** this computer always; private addresses only if listed in your local lab file; the public internet never.
5. **The built-in fake lab** starts three pretend services on this computer: an old SSH server, a router login page, and an AI tool server offering `read_file` and `run_shell`.

## Words to know

- **Reconnaissance (recon):** the attacker's first step: finding out what's there.
- **Port scan:** checking which network doors are open.
- **Banner:** the greeting a service sends, often including its software version.
- **TCP:** the protocol most services use to connect.
- **Scope:** what you're allowed to test. Testing outside it is illegal.
- **MCP server:** a tool server an AI can call.

## The AI-agent angle

- Open AI tool servers are a new top finding: often started on a developer's machine with no password, so anyone who can reach the port can drive the tools.
- An attacker's AI agent runs these checks across thousands of machines and picks targets in minutes. The report notes how long the scan took.
- In the toolbox, scanning needs a person's approval because it sends network traffic.

## Its limits

- TCP connect checks only, and only 64 ports.
- It reports what services say about themselves, which can be wrong or faked.
- On the website, only the sample report runs.

## Try it

1. Press **Show a sample report** and find the top finding.
2. Read why the AI tool server is serious.
3. If you run it locally, press **Start the fake lab and scan it**.

## Check yourself

Q: Why does the tool refuse public internet addresses?
A: Scanning machines you don't own or have permission to test is illegal and harmful.

Q: What is a banner, and why does it matter?
A: The greeting a service sends. If it reveals an old version, an attacker knows which flaws to try.

Q: Why is an AI tool server that answers anyone dangerous?
A: Anyone who can reach it, including a tricked AI agent, can call its tools, like running commands.
