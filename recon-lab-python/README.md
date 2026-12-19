# Recon automation (your own lab only)

A guard walking round your own building checking which doors are open. It checks ports, reads what each service says about itself, and writes up what an attacker would notice.

![Scanning the built-in fake lab](docs/screenshot.png)

## The 60-second explanation

- **Check TCP ports** (at most 64, slowed down on purpose).
- **Read each open door:** the greeting a service sends (its banner), a web page's title and `Server` header, and, for anything that speaks HTTP, whether it's an AI tool server that answers `tools/list`.
- **Write up what matters:** old software versions, versions given away, admin or login pages over plain HTTP, and AI tool servers that answer anyone.

## Scope is enforced in code

| Target | Allowed? |
| --- | --- |
| This computer (`127.0.0.0/8`, `::1`, `localhost`) | Always |
| A private address you list in `lab.local.json` (`{"targets": ["10.0.0.5"]}`) | Yes |
| A private address you haven't listed | Refused |
| Anything on the public internet | Always refused |

`lab.local.json` stays on your computer (it's git-ignored). Host names are resolved first and every address they resolve to is checked, so a name can't sneak a public address through.

## The built-in fake lab

`python recon.py --lab`, or **Start the fake lab and scan it** in the web page, starts three pretend services on this computer only: an old SSH server, a "Router admin login" page that gives away its version, and an AI tool server that lists `read_file` and `run_shell` to anyone who asks. Nothing in it runs anything; it just answers like the real thing would.

## The AI angle

- **Open AI tool servers are a new top finding.** MCP and similar tool servers are often started on a developer's machine with no password. Anyone who can reach the port can drive the tools, and so can an AI agent tricked into calling it.
- **Machine-speed recon.** The report notes how long the scan took. An attacker's AI agent runs these checks across thousands of machines, reads the results and picks targets in minutes.
- **In the toolbox, scanning needs a person's approval** (its effect is `write`: it sends network traffic). The sample report is read-only.

## Run it

```bash
python webui.py                     # web page at http://127.0.0.1:8787
python recon.py --lab               # start the fake lab and scan it
python recon.py 127.0.0.1 --ports 22,80,8080
python recon.py 10.0.0.5            # only if listed in lab.local.json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13), no packages to install.

## Limits

- **TCP connect checks only.** No UDP, no stealth scanning, no exploitation. Real tools like nmap do far more; this shows the idea safely.
- **Banners can lie**, and many services don't send one.
- **Only use it on machines you own** or have written permission to test. The scope rules make that the default, not an option.
