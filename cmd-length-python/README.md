# Command length outlier detector

Most commands a program runs are about the same length. This learns the usual length for each program and flags the commands with far too much small print, then unpacks them so you can see what they really do.

![A Word macro's hidden PowerShell, decoded](docs/screenshot.png)

## The 60-second explanation

- **Per program, not overall.** Admin scripts are long; `whoami` is short. Each program gets its own normal: the median length and a robust measure of spread, so a few odd commands don't skew it.
- **Flag** commands far above their program's normal (8 "typical spreads" or more, and at least 150 characters). Programs seen fewer than 20 times have no normal yet, so they're flagged only when long (400+) or hiding something.
- **Unpack** each flagged command: base64 payloads are decoded (PowerShell's `-EncodedCommand` is UTF-16), links counted, download-and-run patterns (`| sh`, `IEX`) spotted, chained steps counted. Links are defanged.
- **The table** shows what normal looks like for the busiest programs.

## The AI angle

- **Machine-written one-liners.** AI agents happily chain query, filter, compress and upload into one line. The sample's 02:10 command on the admin jump host chains 14 steps; a person would write a script file.
- **Hidden payloads get decoded and checked** with the [IOC extractor](../ioc-extractor-python/)'s injection patterns, in case the payload carries text aimed at AI tools.
- **A poisoned AI coding assistant plugin** in the sample runs `curl ... | sh` through bash, which is flagged even though bash has no history on that machine.

## Data in

Process-start events as CSV or JSON (Sysmon-style column names work): `time`, `host`, `user`, `image`, `command_line`, `parent_image`. The sample is two weeks of synthetic activity on 40 machines with attacks planted on the last day, shared with the other detection tools (`shared/samples/process_events.py`).

## Run it

```bash
python webui.py                 # web page at http://127.0.0.1:8780
python cmdlen.py                # the sample in the terminal
python cmdlen.py events.csv --json
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only.

## Limits

- **Short attacks pass.** `certutil -urlcache -f http://...` is short and evil; the rare program and path detectors catch what this one misses.
- **A program that's always long** (like an installer) only flags what's long even for it.
- **Thresholds are judgement calls**, set to keep the sample's admin scripts quiet.
