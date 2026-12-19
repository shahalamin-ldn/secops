# Command obfuscation playground

See how attackers disguise commands, and how a detector takes the disguise off.

![Six disguises of a harmless command, and one taken off](docs/screenshot.png)

## The 60-second explanation

- **Disguise (left):** type a harmless command and see it disguised six common ways: base64 (`-EncodedCommand`), string splitting (`'Wri'+'te-'+...`), backticks inside words, mixed case, carets for cmd.exe, and character codes. Each comes with a one-line explanation of why it fools a simple search.
- **Take it off (right):** paste any command, from a log or from the left, and it undoes those tricks one step at a time (decode, remove backticks and carets, join split strings, turn character codes back into letters, normalise case), shows each step, scores how disguised it was, and shows the recovered command. Layered disguises (backticks and split strings inside a base64 payload) come apart in order.

**Only harmless commands can be disguised:** a fixed allowlist (Write-Output, Write-Host, echo, Get-Date, Get-Process, Get-Service, Get-ChildItem, dir, whoami, hostname, ipconfig, Get-Location), with no links, pipes, variables or chaining. The reveal side accepts anything, because that's the defender's job.

## The AI angle

A model can produce a fresh disguise for every target, endlessly, so detection that matches exact strings loses. Two things still work: undo the disguise first and look at what the command really does, and treat heavy disguise as a signal in itself, because normal admin commands don't need it. Recovered text is also checked with the [IOC extractor](../ioc-extractor-python/)'s injection patterns, in case the hidden payload carries instructions aimed at AI tools.

## Run it

```bash
python webui.py                                   # web page at http://127.0.0.1:8791
python playground.py disguise "Get-Date"
python playground.py reveal "W\`ri\`te-Output ('hel'+'lo')"
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox both actions are read-only. The tests disguise every allowed command every way and check the reveal side recovers it.

## Limits

- **Six tricks, not all of them.** Real obfuscation tools stack dozens (environment variable slicing, format strings, compression). This shows the idea and the defender's approach.
- **It never runs anything.** Recovered commands are text only.
