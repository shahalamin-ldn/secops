# Study guide: Summary laundering checker

## In one sentence

It checks whether your AI's summary of an email came from the message you can see, or from text an attacker planted for the AI.

## The analogy

Money laundering passes dirty money through a respectable shop, so it comes out looking clean. Here the "shop" is your own AI assistant. The attacker's words go in, and come out in a voice you trust. This tool is the auditor who asks for a receipt for every claim.

## How it works

1. It reads the email twice: as a person's screen shows it, and as a program reads it.
2. It splits it into layers: the new message, quoted history, far below, hidden, invisible characters, and the plain-text copy.
3. It breaks the summary into claims and picks out the facts: money, dates, times, links, addresses, phone numbers.
4. It looks for each claim in the layers. In the message you see? Fine. Only in hidden text? **Laundered.** Only in the quoted history? **Check with the sender.** Nowhere? The AI may have made it up.
5. It makes a **safe copy** with the unseen parts removed.

## Words to know

- **Summary laundering:** an informal name for making an attacker's words look trustworthy by passing them through your AI.
- **Indirect prompt injection:** planting text that an AI will read later.
- **Hidden text:** words styled so people can't see them: tiny, transparent, or the same colour as the background.
- **Plain-text copy:** most emails carry two versions, one styled and one plain. Your screen shows one; a program may read the other.
- **Quoted history:** older messages under a reply. Anyone can type a fake one.
- **Preheader:** the hidden preview line honest newsletters use.
- **Sanitising:** cleaning content before a system uses it.

## The AI-agent angle

- The attack goes after the trust between you and your own tools, not your computer.
- Hiding isn't needed. Researchers fooled a summariser every time with a forged older message in plain sight.
- An AI agent that acts on summaries (pays, replies, forwards) turns a false sentence into a real action.

## Its limits

- It compares facts and wording, not meaning, so it can miss a "not".
- It can't prove a believable old message is fake.
- It can't read text in pictures.
- The sample summaries are written by hand; no AI runs here.

## Try it

1. Pick **1. The fake password warning** and press **Check**. Compare the two columns.
2. Press **Use a fair summary** and check again. What changed, and what didn't?
3. Pick **3. The forged thread**. Nothing is hidden, so what gives it away?
4. Pick **6. An honest newsletter**. It does have hidden text. Why is it clean?

## Check yourself

Q: Why do people trust a laundered summary more than the email itself?
A: Their own assistant wrote it. The attacker borrows that trust.

Q: Why isn't looking for hidden text enough?
A: The attack also works in plain sight, with a forged older message that gives no orders.

Q: What does "laundered" mean next to a claim?
A: The claim only exists in text you weren't shown, so the attacker put it there.

Q: What's the real defence?
A: Clean the email before the AI reads it, and check important claims against the message itself.
