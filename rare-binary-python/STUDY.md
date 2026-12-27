# Study guide: Rare binary execution detector

## In one sentence

It counts every program by its fingerprint across all machines and brings the odd ones out to the top.

## The analogy

A school where every pupil wears the same uniform. You don't need a list of every troublemaker's face to spot a stranger: they're the one in different clothes. A brand-new attack tool can't avoid being rare.

## How it works

1. **Group by fingerprint** (the SHA-256 hash, or the name when there's no hash) and count the machines each program runs on.
2. **Look closer at the rare ones** (on 2 machines or 5% of them, whichever is more) and score them:
   - On 1 machine: 40. On 2: 25.
   - Not signed: +20. In a folder users can write to: +15. First seen in the last day: +15.
   - A famous name with a different fingerprint (a lookalike): +25.
   - Started by Office, a browser, WMI or an AI coding assistant: +10.
   - Long-standing, signed and properly installed: −30.
3. Anything under 30 is dropped, so build servers and developers' tools stay quiet.

## Words to know

- **Binary / executable:** a program file.
- **Hash (SHA-256):** a fingerprint calculated from a file's contents. Change one byte and it changes completely.
- **Prevalence:** how many machines something appears on.
- **Lookalike:** a program using a famous name but with a different fingerprint.
- **Code signing:** a digital signature showing who made the program.

## The AI-agent angle

- AI agents make it cheap to write a fresh tool for every target, so a list of known-bad fingerprints never matches.
- But a brand-new tool can't avoid being rare. In the sample, the top three are an unsigned AI assistant plugin in Downloads, a fake `svchost.exe` in Public, and a dropped `upd.exe` in Temp.

## Its limits

- Rare isn't bad: a specialist's tool or a new install is rare too.
- Windows' own tools aren't rare, so misuse of them needs other detectors.
- Without hashes it groups by name, which can't spot lookalikes.

## Try it

1. Press **Analyse the sample two weeks of process events**.
2. Read the reasons for the top three. Which signals do they share?
3. Find the fake `svchost.exe`. How does the tool know it's not the real one?

## Check yourself

Q: Why does rarity work against AI-written malware?
A: A tool written fresh for one target won't match any known-bad list, but it also can't be common, so it stands out as rare.

Q: How does the tool spot a lookalike svchost.exe?
A: The name is common, but this copy's fingerprint is different from the one on every other machine.

Q: Why is a long-standing, signed, installed program scored down?
A: It's very likely legitimate software, so lowering it keeps the list focused.
