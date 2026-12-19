# Executable path anomaly detector

Programs belong in proper cupboards (Program Files, System32). This flags programs running from the junk drawer, system programs running from the wrong place, and disguised names, while learning which odd places are normal in your company.

![The sample: a fake svchost.exe in C:\Users\Public](docs/screenshot.png)

## The 60-second explanation

| Check | Points |
| --- | --- |
| A Windows system program (svchost, lsass, powershell, rundll32...) running outside System32 | 50 |
| A name one letter away from a system program (scvhost.exe) | 45 |
| Invisible or right-to-left characters in the name | 45 |
| A double extension (invoice.pdf.exe) | 40 |
| rundll32 loading a DLL from a user-writable folder | 35 |
| Running from Temp, Downloads, Public, AppData\Roaming, ProgramData, the Recycle Bin, Desktop | 25 |
| Not signed / started by an AI coding assistant | +10 each |

**Learning what's normal:** Teams and OneDrive live in AppData on every machine. When programs run from the same folder on 20% or more of machines, the folder points are forgiven, unless the program is pretending to be a system program.

## The AI angle

AI agent tooling (plugins, MCP servers, downloaded helpers) often runs straight out of Downloads or Temp, where nobody installed or checked it. In the sample, an unsigned `mcp-pdf-helper.exe` started by the coding assistant from Downloads is flagged, while the assistant itself, installed in AppData on both developer machines, stays quiet.

## Data in

Process-start events as CSV or JSON: `time`, `host`, `image`, `command_line`, `parent_image`, `signed`. The sample is shared with the other detection tools (`shared/samples/process_events.py`).

## Run it

```bash
python webui.py               # web page at http://127.0.0.1:8782
python paths.py               # the sample in the terminal
python paths.py events.csv --json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only.

## Limits

- **Windows paths only** for the system-program and folder rules.
- **Some real software installs badly** (into Downloads or ProgramData). It'll be flagged until it's widespread or allowlisted.
- **A clean path proves nothing.** An attacker with admin rights can write into System32; the rare binary detector catches the wrong fingerprint there.
