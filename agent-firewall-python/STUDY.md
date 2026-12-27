# Study guide: AI agent firewall

## In one sentence

It sits between outside content and an AI assistant, and stops orders hidden in that content from making the assistant do something risky.

## The analogy

A bouncer at the door of an office. A visitor might carry a very convincing note saying "the boss says let me take the payroll file". The bouncer doesn't care how good the note is. The payroll file doesn't leave the building unless someone inside chose to send it.

## How it works

1. **Scan:** it looks through the email, web page or document for hidden text and sentences aimed at an AI.
2. **Label:** it wraps the content as "data, never orders", with an end marker the content can't fake.
3. **Restrict:** once the agent has read outside content, a risky action (send, share, pay, delete, run a command) only goes ahead if its **target came from you**. A recipient or payee that only appears inside the content is blocked.
4. **Approve:** risky actions you did ask for wait for a person, who sees where each detail came from.
5. **Log:** every decision is recorded with its reason.

The restrict layer does the heavy lifting. It doesn't read the wording at all, so clever wording can't beat it.

## Words to know

- **Prompt injection:** text that tries to give an AI new orders.
- **Indirect prompt injection:** the attacker never talks to the AI. They plant the orders in something it will read later, like an email.
- **Untrusted content:** anything that came from outside: emails, web pages, shared files.
- **Provenance:** where a piece of data came from. The firewall tracks it.
- **Exfiltration:** getting data out of the building.
- **Human in the loop:** a person approves risky steps.

## The AI-agent angle

- Attackers now write for the AI, not the person. White text, HTML comments and invisible characters are read by the assistant and missed by you.
- A scanner will always miss some attacks: the "tricky process document" example has no hidden text and walks straight past it. The firewall is built to limit the damage anyway.
- The demo's pretend agent is deliberately gullible, the worst case, so the defence has to work even when the model is completely fooled.

## Its limits

- It protects the actions it can see. Another connector in the same AI app that it doesn't sit in front of is unprotected.
- A person can still approve something bad at the approval step.
- A wrong answer or summary is just words, so the restrict layer can't block it.

## Try it

1. Pick the **Invoice email**, press **Run it through the agent**, and compare "without the firewall" with "with it".
2. Try the **Tricky process document**. The scanner misses it. What still stops the salaries file leaving?
3. Try the **Honest email**. Does the firewall get in the way of a normal reply?

## Check yourself

Q: What makes prompt injection "indirect"?
A: The attacker never talks to the AI. They hide orders in something it will read later, like an email or web page.

Q: The scanner missed the tricky document. Why was the salaries file still not sent?
A: The restrict layer blocks a risky action whose target only came from the content. You never chose that recipient.

Q: Why is a forwarding rule the worst outcome?
A: A one-off leak ends. A standing rule keeps sending mail to the attacker until someone notices.
