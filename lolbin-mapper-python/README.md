# LOLBIN abuse mapper

A field guide to everyday Windows tools that attackers borrow ("living off the land", LOLBINs), with how to spot each one being misused.

![Checking a command and scanning the sample](docs/screenshot.png)

## The 60-second explanation

- **The guide:** 23 built-in tools (certutil, bitsadmin, mshta, rundll32, regsvr32, msiexec, wmic, PowerShell, cmd, msbuild, installutil, cmstp, forfiles, schtasks, reg, vssadmin, wevtutil, netsh, curl, tar, ntdsutil, nltest, sc). Each has what it's normally for, how it's abused, its MITRE ATT&CK v20.1 technique, the command-line shapes that are rare in normal use, and a normal and a suspicious example (defanged).
- **Check a command:** paste one, and it names the borrowed tools in it and which misuse patterns match.
- **Scan process events:** every borrowed-tool run is checked, grouped by tool, machine and pattern. Anything seen on 5 or more days is labelled **routine** (the sample admin's daily `-ExecutionPolicy Bypass` scripts); the rest is **unusual**. In the sample that leaves four lines, all part of the planted attacks.

## The AI angle

AI agents love built-in tools. They're already installed, signed by Microsoft, allowed by most security controls, and so well documented that a model knows exactly how to use them. That's why detection here looks at *how* a tool is used (the command-line shape), not whether it ran. And because patterns alone are noisy, it separates a two-week habit from something new today.

## Run it

```bash
python webui.py                                   # web page at http://127.0.0.1:8789
python lolbins.py "vssadmin delete shadows /all /quiet"
python lolbins.py --scan                          # the shared sample
python lolbins.py --scan events.csv
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only. The tests check every guide entry: its suspicious example must match a pattern and its normal example must not.

## Limits

- **A starting set, not a full catalogue.** The LOLBAS project lists far more; these are the most common.
- **Patterns can be dodged** with renamed copies, odd quoting or other disguises. The obfuscation playground and path tools cover some of that.
- **"Routine" means habitual, not approved.** A long-running bad habit is still bad.
