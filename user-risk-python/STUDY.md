# Study guide: User risk scoring tool

## In one sentence

It scores every account, including service accounts and AI agents, on how easy it is to take over times how much damage it could do, and shows which fixes remove the most risk.

## The analogy

A home insurer's survey. A house with a flimsy lock is more likely to be burgled; a house with a safe full of jewellery would lose more if it was. Risk is both together. The surveyor also tells you which single upgrade (better locks everywhere) cuts the most risk.

## How it works

1. **Likelihood points:** weak or missing MFA (text codes and push approvals score worse than apps; hardware keys score below zero), MFA exclusions, leaked passwords, phishing-test clicks, unused accounts, external forwarding, and what the sign-in logs say.
2. **Impact multipliers:** admin rights (×2), senior leaders (×1.4), sensitive data (up to ×1.5), AI agents that can act or send data outside, admin service accounts.
3. Score = likelihood × impact, capped at 100, with every point explained.
4. **Fix these first:** each fix is tried on every account it fits, and the tool adds up the risk removed.
5. It scores the account, not the person. Good habits take points off.

## Words to know

- **Likelihood × impact:** the classic way to measure risk.
- **Phishing-resistant MFA:** hardware security keys that can't be tricked into approving a fake site.
- **MFA exclusion:** an account allowed to skip MFA.
- **Service account:** an account used by a program, not a person.
- **Least privilege:** giving each account only the access it needs.

## The AI-agent angle

- AI makes phishing convincing at scale and MFA fatigue cheap to automate, so MFA strength matters more than ever.
- **AI agents are accounts too.** One that can act without approval gets +20: one prompt injection and it acts for the attacker. No named owner is +10.
- **Public leaders' voices:** a senior leader with public talks gets +8, because that's enough audio to clone their voice for fraud calls.
- Sign-in stories feed in: a likely takeover adds 40 points.

## Its limits

- The points are judgement calls, explained but not a standard.
- It's only as good as the account data you give it.
- It's for deciding what to fix first, never for blaming people.

## Try it

1. Press **Load the sample company** and filter to **AI agents**. Why does the top agent score high?
2. Read "Fix these first". Which fix removes the most risk?
3. Find hr-manager. What pushed it into the top three?

## Check yourself

Q: Why is risk likelihood times impact, not just one of them?
A: An easy-to-hack account with no access, or a powerful account that's very well protected, are both lower risk than one that's easy to hack and powerful.

Q: Why does an AI agent that acts without approval score higher?
A: One prompt injection in an email or ticket and it acts for the attacker with nobody checking.

Q: Why does a public speaker get extra points?
A: Recordings of their voice let attackers clone it for fraud calls.
