# Email threat benchmark

Project 39, in the **Email** section. Python standard library only, web UI, 19 tests.

## In plain English

An exam for email detectors. Twenty attacks, each paired with an honest email that looks just like it: an **evil twin**. A detector only scores a point when it gets **both** twins right. You can also take the exam yourself, or paste it into an AI and mark its answers.

![The scoreboard: strong on practice, weak on the exam](docs/screenshot.png)

## The result, and why it's the interesting part

| Detector | Practice pairs | Exam pairs | Attacks caught | False alarms |
|---|---|---|---|---|
| Flag everything | 0/10 | 0/10 | 20/20 | 20/20 |
| Old keyword filter | 1/10 | 0/10 | 4/20 | 7/20 |
| [Phishing analyser](../phishing-analyser-python/), first try | 3/10 | 3/10 | 11/20 | 5/20 |
| Phishing analyser, now | **10/10** | **4/10** | 15/20 | 1/20 |

The analyser had passed all six of its own samples. This showed it wasn't nearly as good as that looked. Improving it on the practice half took practice from 3 to 10, and the exam only from 3 to 4: **it mostly learned the practice emails**. That's called overfitting, and without an exam half it would have looked like a perfect detector. The exam's misses are left unfixed on purpose, because fixing them would turn the exam into more practice.

## How it works

- **Pairs right is the headline.** "Flag everything" catches every attack and still scores 0, because it also blocks every honest twin.
- **Ten kinds of trick, two pairs each:** password theft, payment fraud, phone-call scams, harmful attachments, QR codes, blackmail, abused genuine services, calendar invites, text aimed at AI, and hacked real accounts.
- **Practice and exam.** The first pair of each kind may be used to improve a detector. The second may not.
- **Written first, scored second.** All forty emails were finished before any detector ran on them. The first score is frozen in `results/first_run.json`.

## Inspired by BITE, not BITE

[BITE](https://theresanaiforthat.com/benchmark/bite-hard/) (Benchmark for Identifying Threats in Email) tests whether AI models can tell real targeted attacks from legitimate mail that resembles them. Its emails are real, labelled by analysts and private. This borrows the idea of pairing attacks with lookalikes and nothing else: the emails here are made up, there are far fewer, and **the scores can't be compared**.

## Run it

```
python bench.py                       # the scoreboard
python bench.py --prompt exam         # the exam as text for an AI model
python bench.py --mark answers.txt    # mark its answers ("E01 attack", one per line)
python webui.py                       # the web page, on this computer only
```

Use a plain chat with no access to your email, files or accounts: some of these emails try to give orders to an AI.

## Limits

- **It's small.** One exam pair is worth 10 points, so small differences mean little.
- **One author wrote the emails and the detector.** The exam was never used for tuning, but it isn't independent the way real, analyst-labelled mail is.
- **Made-up emails are tidier than real ones.**
- **No AI model has been scored yet.** The scoreboard only shows detectors that were actually run.
- **The emails are public**, so a future AI model may have seen them.

## Security of the tool itself

Reads only, saves nothing, no network calls. Every address is a `.example` domain or a well-known service's real sender domain; phone numbers come from Ofcom's range for drama; attachments are empty placeholders. Email text goes into the page as text, never HTML. Labels never leave with the quiz or the AI prompt.

Frameworks: MITRE ATT&CK T1566 (phishing), T1656 (impersonation), T1657 (financial theft); MITRE ATLAS AML.T0051.001 (indirect prompt injection).
