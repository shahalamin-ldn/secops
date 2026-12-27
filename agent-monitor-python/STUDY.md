# Study guide: Agent behaviour monitor

## In one sentence

It learns how the toolbox's AI agent normally behaves, then flags the moments it starts acting like it's been hijacked.

## The analogy

A shop manager who knows their staff. They know Sam takes about ten minutes per customer and never touches the safe. If Sam suddenly starts racing through the till and trying the safe door right after reading a strange note, the manager notices. The monitor does that for an AI agent.

## How it works

1. It reads the toolbox's audit log: a record of every call the agent made, never the content it analysed.
2. It learns "normal" from everything before the last 24 hours: the usual tools, the usual pace and the usual working hours.
3. It checks the last day for warning signs:
   - **A change requested right after risky output:** the agent read text that tried to instruct it, then asked to change something. The clearest sign of a hijack.
   - **Machine-speed bursts:** far more calls per minute than normal.
   - **First-time tools**, **probing** blocked tools, and **fuzzing** (trying input shapes until one gets through).
   - **Rubber-stamping:** a person approving requests too fast to have read them.
4. If anything is high, it shows the "AI system compromised" playbook: contain, preserve evidence, undo, find the poisoned source, rotate secrets, report.

## Words to know

- **Audit log:** the record of who did what and when.
- **Baseline:** what normal looks like, learned from history.
- **95th percentile:** the pace the agent stays under 95% of the time. Used as its normal top speed.
- **Kill switch:** a button that cuts off all agents at once.
- **Rubber-stamping:** approving without really checking.
- **Lethal trifecta:** an AI that reads untrusted content, can see private data, and can send things out. All three together is dangerous.

## The AI-agent angle

- A hijacked agent doesn't break in. It uses the access it already has, so you catch it by behaviour, not by a password alarm.
- Agents work at machine speed, so a sudden burst is a strong signal that no person is guiding it.
- The weakest link is often the human approving requests. The monitor watches the approver too.

## Its limits

- The audit log is lost when the toolbox stops. A real setup would send it to a log store.
- It can't yet tell two agents apart in one stream.
- Thresholds were tuned on synthetic data and would need tuning on real history.

## Try it

1. Press **Analyse the sample week** and find the 14:06 poisoned email. How many seconds until the agent asked for a change?
2. Look at the 15:30 finding. Who was misbehaving there, the agent or a person?
3. Read the playbook and put the steps in your own words.

## Check yourself

Q: Why is "a change requested right after risky output" the strongest sign?
A: It links cause and effect: the agent read text trying to instruct it, then immediately tried to change something.

Q: Why does the monitor need history before it can flag a burst?
A: A burst only means something compared with the agent's normal pace, which it learns from history.

Q: What's rubber-stamping, and why does it matter?
A: A person approving requests too quickly to have checked them. It turns the human safety step into no safety at all.
