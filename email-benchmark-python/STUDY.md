# Study guide: Email threat benchmark

## In one sentence

It's an exam that measures how well a detector tells attacks from honest emails that look almost the same.

## The analogy

A driving test. Anyone can pass on the quiet road they practised on. The examiner takes you somewhere new. And you fail for braking at every green light, just as you fail for running a red one.

## How it works

1. There are 20 pairs. Each has an attack and its honest twin, with one clue that separates them.
2. A detector says "attack" or "honest" for all 40 emails.
3. It scores a point only when **both** twins in a pair are right.
4. Half the pairs are **practice**: you may study them to improve a detector. Half are the **exam**: you may not.
5. The gap between the two scores shows how much was real learning and how much was memorising.

## Words to know

- **Benchmark:** a fixed test, so different detectors can be compared fairly.
- **Evil twin:** an attack written to look like a specific honest email.
- **False alarm (false positive):** an honest email flagged as an attack.
- **Miss (false negative):** an attack let through.
- **Overfitting:** learning the practice questions instead of the subject.
- **Hold-out set:** the exam half, kept away from tuning.
- **Baseline:** a simple detector to beat, like "flag everything".
- **BITE:** Benchmark for Identifying Threats in Email, the real benchmark that inspired this one.

## The AI-agent angle

- Companies are putting AI models in charge of sorting email. "It seems good" isn't evidence; a score on unseen, hard cases is.
- Two pairs aim at the AI itself, with orders hidden in the email it's judging.
- The hardest attacks come through genuine services and real hacked accounts, where every technical check passes.

## Its limits

- Twenty pairs is small, so one pair changes the score a lot.
- The same author wrote the emails and the detector.
- The emails are made up. BITE uses real ones.
- No AI model has been scored on it yet.

## Try it

1. Press **Run the exam**. Why does "Flag everything" score zero when it catches every attack?
2. Compare the analyser's practice and exam scores. What does the gap tell you?
3. Press **Try it yourself** and play ten emails. Which clue did you use most?
4. Open a pair marked "Missed the attack". Could you write a rule that catches it without blocking its twin?

## Check yourself

Q: Why must both twins be right to score?
A: Otherwise a detector could score well by flagging everything. Getting the honest one right matters as much as catching the attack.

Q: The analyser scored 10 out of 10 on practice and 4 out of 10 on the exam. What happened?
A: Overfitting. It learned the practice emails rather than how to spot attacks in general.

Q: Why not just fix the exam misses too?
A: Then the exam becomes practice, and there's nothing left to tell you how it does on something new.

Q: Why can't these scores be compared with BITE's?
A: They're different emails. BITE uses hundreds of real ones labelled by analysts; these are 40 made-up ones.
