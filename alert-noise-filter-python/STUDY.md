# Study guide: Alert noise filter

## In one sentence

It cuts down false alarms with narrow, expiring exceptions, and shows what each one would have hidden before you accept it.

## The analogy

A smoke alarm that goes off every time you make toast. Ripping it off the ceiling stops the noise, and also stops it warning you about a real fire. The better fix is "ignore toast smoke, in the kitchen, at breakfast time, for the next month", and anything else still sets it off.

## How it works

1. **Group duplicates:** the same alert from the same machine, account and address within an hour becomes one case. Nothing is hidden; 2,382 alerts become 824 things to look at.
2. **Compare two ways to cut noise:**
   - **The shortcut:** switch off the noisiest rules. 87% quieter, and it would have hidden 26 real attacks.
   - **The careful way:** "ignore this rule, only for this machine or account, at its usual hours and volume, for 30 days, with a named owner and reason". 22% quieter, and hides 0 real attacks.
3. **Replay:** every suggestion is tested on past alerts so you see what it would have hidden.
4. **Never silenced:** P1s, rules where most alerts are AI-related or machine-speed, and patterns that included a confirmed attack.

## Words to know

- **False positive:** an alert about something harmless.
- **Alert fatigue:** so many false alarms that people stop looking properly.
- **Suppression:** a rule saying "don't show me this alert".
- **Scope:** how narrow a suppression is: which machine, account, hours.
- **Replay:** testing a rule against past data before switching it on.
- **Expiry:** the date a suppression stops working unless renewed.

## The AI-agent angle

- Suppressions are a map of your blind spots. An attacker's AI agent that learns "encoded PowerShell on admin-jump-01 is always ignored" can hide its own there. Each suggestion spells out how an attacker could blend in.
- AI agents work at machine speed, so suppressions carry a volume ceiling and a burst always starts a new case.
- Accepting a suppression through the toolbox is a write action, so an AI agent can suggest it but a person must approve it.

## Its limits

- The replay only knows the attacks in past data. A new attack pattern could still match a suppression.
- Narrow suppressions save less work than the shortcut. That trade is deliberate.
- The data is synthetic.

## Try it

1. Load the **Synthetic fortnight** and compare the shortcut with the careful way.
2. Open a suggestion and read "how an attacker could blend in".
3. Find a rule that's never suggested for silencing. What's the reason?

## Check yourself

Q: Why is "switch off the noisy rule" dangerous?
A: It also hides any real attack that rule would have caught. On the sample, 26 of them.

Q: What makes a suppression narrow?
A: It's limited to one machine or account, its usual hours and volume, and it expires with a named owner and reason.

Q: Why is a list of suppressions useful to an attacker?
A: It tells them exactly where nobody is looking, so they can hide their activity there.
