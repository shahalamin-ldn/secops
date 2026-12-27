# Study guide: Secrets scanner

## In one sentence

It searches a project's files, logs and Git history for passwords, keys and tokens that should never be there, and tells you what to revoke first.

## The analogy

A sniffer dog at airport security. It doesn't need to open every bag by hand: it knows the smell of what's not allowed. Some things it knows by shape (a key that starts `AKIA` is an AWS key), others by context (anything labelled "password" with a real value next to it).

## How it works

1. It reads the files you give it, and any Git history.
2. **By shape:** 19 rules for known key formats from AWS, Azure, GitHub, OpenAI, Anthropic, Stripe, Slack and others, plus private keys.
3. **By context:** a value assigned to something called password, token, secret or api_key.
4. **By randomness:** a long string random enough to be a key, measured by entropy.
5. It **leaves decoys alone** and says why: placeholders, environment variables, secret-store references, published examples, public keys, file fingerprints.
6. It **masks** every value (first and last four characters only) and groups the same secret found in several places.
7. It lists **what to do, in order**: revoke first, then check logs, then remove, then clean history, then prevent.

## Words to know

- **Secret:** anything that proves who you are to a system: a password, API key, token or private key.
- **API key:** a long password a program uses to call a service.
- **Token:** a credential that acts as a logged-in session.
- **Private key:** the secret half of a key pair. The public half is safe to share.
- **Entropy:** how random a string is. Real keys are very random; ordinary words aren't.
- **Revoke / rotate:** switch the old secret off and issue a new one.
- **.env file:** a file of local settings and secrets that should never be committed.
- **Git history:** every past version of every file. "Deleted" secrets are still in it.
- **LLMjacking:** stealing AI keys to run models on someone else's bill.

## The AI-agent angle

- Bots watch every public push and try leaked keys within minutes, so deleting the commit is too late. Revoking comes first.
- AI keys are a top target now (LLMjacking).
- AI coding assistants spread secrets: the sample's agent ran `env` and its log now holds three AI keys. Assistant config files often hold tokens too.
- A hidden note can tell an assistant to paste `.env` into a pull request. The scanner flags text like that.

## Its limits

- It doesn't check whether a key works, because that would mean sending it somewhere.
- Secrets that are split up, encoded, or have an unknown format and an innocent name can be missed.
- A clean result isn't proof: it only sees what you give it.

## Try it

1. Press **Scan** and read "What to do, in this order". Why is revoking first?
2. Open the OpenAI key. Where else does it appear, and how did it get there?
3. Open the Azure storage key. It was deleted from the code, so why is it still a problem?
4. Scroll to "Looked like secrets, but aren't" and pick one decoy. Do you agree with the reason?

## Check yourself

Q: Why isn't deleting a leaked key from the code enough?
A: It's still in Git history, and bots may already have copied it. The key has to be revoked so it stops working.

Q: What's the difference between finding a secret by shape and by context?
A: By shape means the value matches a provider's known pattern. By context means it's assigned to something named like a password or token.

Q: Why does the scanner leave a password read from os.environ alone?
A: The code only names the variable; the real value lives outside the code. That's the right way to handle secrets.

Q: Why does the scanner never show the whole secret?
A: Its output might be pasted into a ticket or chat, or read by an AI agent. Showing the full value would leak it again.
