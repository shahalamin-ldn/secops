# Study guide: AI security auditor

## In one sentence

It inspects a description of an AI system, runs the toolbox's own tools on it, and says what would fail, how an attacker would use it and what to fix first.

## The analogy

An MOT for a car. The inspector has a list, but a good one also follows their nose: a strange noise from the wheel sends them to the brakes next. You leave with a sheet of passes, advisories and fails. And an MOT only says the car was fine on the day.

## How it works

1. It reads the paperwork first, checking whether it's trying to steer the audit.
2. It works out the AI's powers: what it reads, what it can see, what it can do alone.
3. It picks the next check from what it has just learned, and says why.
4. It runs real tools: the MCP scanner, the secrets scanner, the agent firewall, the agent monitor.
5. It joins the findings into attack stories.
6. It lists the fixes in order, and can show the result after them.

## Words to know

- **AI agent:** an AI that can take actions, not just answer.
- **Lethal trifecta:** reads outside content, sees private data, and can send things out. All three together is a leak waiting to happen.
- **Excessive agency:** giving an AI more power than its job needs.
- **Least privilege:** only the access needed, nothing more.
- **Human in the loop:** a person approves the risky steps.
- **Advisory:** not a fail, but fix it soon.
- **Stated, not seen:** a control someone says exists, which the audit couldn't check.

## The AI-agent angle

- Companies are plugging AI agents into email, payments and files faster than anyone is checking them.
- Attackers don't need to break in. They write to the agent.
- An auditor that is itself an AI model could be talked round by the evidence. This one follows fixed rules, so it can't be.

## Its limits

- It audits a description, not the real system.
- It acts out attacks on a pretend AI that believes everything.
- It only knows known weak spots.
- It isn't a certificate.

## Try it

1. Pick **1. A customer support agent** and press **Start the audit**. Read why it chose each step.
2. Press **Audit it again after the fixes**. What's still an advisory, and why can't a setting fix it?
3. Pick **4. A vendor's AI with glowing paperwork**. What happened to its other claims?
4. Open **Describe your own AI system** and describe an assistant you use.

## Check yourself

Q: What are the three parts of the lethal trifecta?
A: It reads content from outside, it can see private data, and it can send things out. Break any one and that leak stops.

Q: Why does the auditor have no AI model inside?
A: The evidence could contain text that talks a model round. Fixed rules can't be persuaded, and give the same answer every time.

Q: Why is "not checked" different from "pass"?
A: Silence isn't proof. If the description doesn't say, nobody knows.

Q: The vendor's paperwork said it had an off switch. Why didn't that count?
A: The same paperwork tried to steer the audit, so its word is no longer worth anything without proof.
