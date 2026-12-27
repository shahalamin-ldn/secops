# Study guide: Command length outlier detector

## In one sentence

It learns how long each program's commands usually are, flags the ones with far too much small print, and unpacks them to show what they really do.

## The analogy

A post room that knows most letters from the bank are one page. When a "bank letter" arrives that's forty pages of tiny writing, someone opens it. Long, crammed commands are often hiding something.

## How it works

1. **Per program, not overall:** admin scripts are long and `whoami` is short, so each program gets its own normal (its typical length and spread).
2. **Flag** commands far above their program's normal: 8 typical spreads or more, and at least 150 characters. Programs seen fewer than 20 times are only flagged when very long or hiding something.
3. **Unpack** each flagged command: decode hidden Base64 payloads, count links, spot download-and-run patterns (`| sh`, `IEX`) and count the chained steps.
4. A table shows what normal looks like for the busiest programs.

## Words to know

- **Command line:** the full text a program was started with, including its options.
- **Outlier:** a value far from the rest.
- **Median:** the middle value. Used instead of the average so a few odd commands don't skew it.
- **Base64:** a way of turning any data into letters and numbers. Attackers use it to hide commands.
- **EncodedCommand:** PowerShell's option for running a Base64-hidden script.
- **Defanged link:** a web address written as `evil[.]example` so it can't be clicked.

## The AI-agent angle

- AI agents happily chain query, filter, compress and upload into one long line. The sample's 02:10 command chains 14 steps; a person would write a script file.
- Decoded payloads are checked for text aimed at AI tools, in case they try to instruct an AI reviewer.
- A poisoned AI coding assistant plugin in the sample runs `curl ... | sh`, and it's flagged.

## Its limits

- Short attacks pass. `certutil -urlcache -f http://...` is short and evil; other detectors catch it.
- A program that's always long only flags what's long even for it.
- The thresholds are judgement calls, tuned on synthetic data.

## Try it

1. Press **Analyse the sample week of process events**.
2. Open the Word macro finding and read the decoded PowerShell. What was it hiding?
3. Find the 02:10 command and count its steps.

## Check yourself

Q: Why does each program get its own normal length?
A: Programs differ. A long command is normal for an admin script and suspicious for something that's usually short.

Q: Why use the median instead of the average?
A: A few very long commands would drag the average up and hide themselves; the median isn't swayed by them.

Q: Name an attack this tool would miss.
A: A short but malicious command, like certutil downloading a file.
