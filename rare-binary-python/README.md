# Rare binary execution detector

Most programs run on lots of machines. This counts every program by its fingerprint across all machines and surfaces the odd ones out.

![The sample: three planted programs at the top](docs/screenshot.png)

## The 60-second explanation

- **Group by fingerprint** (SHA-256, or the name when there's no hash) and count the machines each program runs on.
- **Look closer at the rare ones** (2 machines or 5% of them, whichever is more), and score them:

| Signal | Points |
| --- | --- |
| On 1 machine / 2 machines | 40 / 25 |
| Not signed | +20 |
| In a folder users can write to (Temp, Downloads, Public, AppData\Roaming, ProgramData) | +15 |
| First seen in the last day | +15 |
| A famous name (on 5+ machines) with a different fingerprint: a lookalike | +25 |
| Started by Office, a browser, WMI or an AI coding assistant | +10 |
| Long-standing (7+ days), signed and properly installed | −30 |

- Anything under 30 is dropped, so the build server's tools and the developers' Git stay quiet.

## The AI angle

AI agents make it cheap to write a fresh tool for every target, so a list of known-bad fingerprints never matches. But a brand-new tool can't avoid being rare. In the sample, the top three are an unsigned AI assistant plugin in Downloads (`mcp-pdf-helper.exe`, started by the coding assistant), a fake `svchost.exe` in `C:\Users\Public`, and a dropped `upd.exe` in Temp.

## Data in

Process-start events as CSV or JSON: `time`, `host`, `image`, `sha256`, `signed`, `parent_image`. The sample is shared with the other detection tools (`shared/samples/process_events.py`).

## Run it

```bash
python webui.py              # web page at http://127.0.0.1:8781
python rare.py               # the sample in the terminal
python rare.py events.csv --json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only.

## Limits

- **Rare isn't bad.** A specialist's tool or a new install is rare too; the reasons are there so a person can judge.
- **Windows' own tools aren't rare.** `certutil` or `rundll32` used badly show up only when they're unusual in your data; the path and parent-child tools help there.
- **Needs fingerprints.** Without hashes it groups by name, which can't spot lookalikes.
