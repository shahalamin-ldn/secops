# Security policy generator

Project 41, in the **Harden** section. Python standard library only, web UI, 19 tests.

## In plain English

A security policy is a company's house rules for staying safe. This page explains them on one page, shows a finished example, and writes a **one-page policy** for your company from a few answers. It also checks a policy you already have for anything vague, missing or out of date.

![The example policy beside the form that wrote it](docs/screenshot.png)

## What it does

1. **Explains:** policy, standard and procedure; what a good policy has; what usually goes wrong.
2. **Writes:** name an owner, a place to report problems and what your company does. You get plain rules, each with a reason, that print on one A4 page. Rules only appear if they apply to you.
3. **Asks you to check the promises:** a policy that says "we back up every day" had better be true. Each rule comes with what you need to have in place first.
4. **Checks:** paste an old policy to find forced password changes, "appropriate measures", missing owners and nothing about AI.

## The AI rules

Most policy templates were written before AI assistants. This one covers three things:

- **AI assistants:** an approved list, what never to paste in, and checking a summary before acting on it.
- **AI agents:** a named owner, a limited account, a log, an off switch, and a person approving risky actions. These are the same things the [AI security auditor](../ai-auditor-python/) looks for.
- **AI-written scams:** judge the request, not the writing, and ring back on a number you already have.

## What the rules are based on

Checked in December 2026:

- NCSC: [no forced regular password expiry](https://www.ncsc.gov.uk/blog-post/problems-forcing-regular-password-expiry), and [three random words](https://www.ncsc.gov.uk/blog-post/three-random-words-or-thinkrandom-0).
- [Cyber Essentials changes for April 2026](https://iasme.co.uk/articles/important-update-changes-to-cyber-essentials-for-april-2026/): MFA for every cloud service that offers it, and critical or high-risk updates within 14 days.
- ICO: [report a serious personal data breach within 72 hours](https://ico.org.uk/for-organisations/advice-for-small-organisations/personal-data-breaches/72-hours-how-to-respond-to-a-personal-data-breach/) of becoming aware of it.

## Run it

```
python policygen.py                       # the example policy
python policygen.py --answers mine.json   # your company
python policygen.py --check policy.txt    # check one you have (exit code 1 if there's something to improve)
python webui.py                           # the web page
```

## Limits

- **A starting point, not legal advice.** Have someone who knows your business read it.
- **Written for small and medium UK companies.** Other countries have different breach rules, and regulated sectors need more.
- **Following it doesn't make you certified** for Cyber Essentials or anything else.
- **The checker looks for words, not meaning.** It can miss a bad rule that's written clearly.
- **Guidance changes.** Check the sources above when you review your policy.

## Security of the tool itself

No network calls and nothing saved. Answers are stripped of markup and shown as text, never HTML. The web UI listens on 127.0.0.1 only and checks Host and Origin.
