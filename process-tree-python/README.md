# Suspicious parent-child process mapper

Every program is started by another one, like a family tree. This builds the trees for every machine and highlights the odd couples.

![The sample: an AI coding assistant's poisoned plugin and download-and-run shell](docs/screenshot.png)

## The 60-second explanation

- **Build the trees** from process IDs (pid → ppid, checked against the parent's name), per machine.
- **Mark odd links** with a rule table:

| Pair | Points |
| --- | --- |
| Office (Word, Excel, Outlook...) starting a shell or a Windows tool attackers borrow | 50 |
| AI coding assistant starting a shell that downloads and runs code | 45 |
| Browser starting a shell; WMI starting a shell | 40 |
| Service manager starting a shell; a shell fetching files with certutil, bitsadmin, curl | 35 |
| AI coding assistant starting an unsigned program (a hand-installed plugin) | 35 |
| Anything starting an unsigned program from Temp, Downloads, Public or Roaming | 30 |
| The pair has never been seen on another machine | +15 |
| 20+ children within 60 seconds (machine speed) | +25 |

- **Each finding is a whole chain**, from its top ancestor down, drawn as a tree with odd links marked. Repeated identical children are collapsed ("+39 more like it"). Links are defanged.

## The AI angle

AI coding assistants legitimately start git, test runners and shells, so that alone isn't flagged (the sample's two developer machines do it hundreds of times). What's flagged is the assistant starting something new and unsigned (`mcp-pdf-helper.exe` from Downloads), a shell under it that pipes the internet into `sh` and posts cloud keys out, and that shell sweeping the disk for `.env` files at machine speed: 40 processes in 28 seconds.

## Data in

Process-start events as CSV or JSON: `time`, `host`, `image`, `command_line`, `parent_image`, `pid`, `ppid`, `signed`. The sample is shared with the other detection tools (`shared/samples/process_events.py`).

## Run it

```bash
python webui.py              # web page at http://127.0.0.1:8785
python ptree.py              # the sample in the terminal
python ptree.py events.csv --json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only.

## Limits

- **Process IDs get reused.** Matching pid to ppid also checks the parent's name, but long logs can still mis-link.
- **Rules are a starting set.** Real detection content (like Sigma rules) has hundreds; this shows the idea with the classics.
- **Some admin tools really do use WMI to start PowerShell.** That's why the rarity check matters: a pair your company sees daily scores lower.
