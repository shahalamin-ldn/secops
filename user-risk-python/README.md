# User risk scoring

Which accounts would hurt most if taken over? Every account (people, service accounts and AI agents) gets a **likelihood** (how easy it is to take over) times an **impact** (how much damage it could do), capped at 100. Every point comes with its reason, and the tool shows which fixes remove the most risk across the company.

It scores the account, not the person. It's for deciding what to fix first, never for blame. Good habits, like reporting phishing or using a hardware key, take points off.

![The sample company, with an AI agent selected](docs/screenshot.png)

## The 60-second explanation

- **Likelihood points:** weak or missing MFA (text codes and push approvals score worse than authenticator apps, and hardware keys score below zero), MFA exclusions, leaked passwords, phishing-test clicks, accounts unused for 90+ days, external forwarding, apps with broad access, and what the sign-in logs say.
- **Impact multipliers:** admin rights (×2), senior leaders (×1.4), sensitive data (up to ×1.5), AI agents that can change things or send data outside the company, and admin service accounts.
- **Fix these first:** each fix (move to a key, end an MFA exclusion, make an AI agent ask before acting, split admin rights out...) is tried on every account it fits, and the tool adds up how much risk it removes. In the sample, moving 19 people to phishing-resistant keys removes the most by far.

## The AI angle

- **MFA strength matters more than before.** AI makes phishing pages and messages convincing at scale, and MFA fatigue (spamming approval prompts) is cheap to automate. Text codes and push approvals score worst after no MFA at all; hardware keys can't be phished or fatigued.
- **Phishing-test clicks count** because AI makes real phishing look as good as the tests.
- **AI agents are accounts too.** An agent that can act without a person approving gets +20: one prompt injection in a ticket, email or web page and it acts for the attacker. No named owner is +10. Being able to send, export or pay outside the company raises the impact.
- **Public leaders' voices.** A senior leader with public talks or videos gets +8: that's enough audio to clone their voice for fraud calls.
- **Sign-in stories feed in.** Give it sign-in records and it runs the [login story builder](../login-story-python/) next door: a likely takeover adds 40 points. In the sample, that pushes hr-manager into the top three.

## Data in

CSV or JSON, one row per account. Only `account` is required. Columns: `type` (human, service, ai_agent), `department`, `role`, `admin`, `executive`, `public_voice`, `mfa` (key, app, push, sms, none), `mfa_excluded`, `data_access` (low, medium, high), `phishing_clicks_90d`, `phishing_reports_90d`, `leaked_password`, `password_age_days`, `days_since_login`, `external_forwarding`, `risky_app_consents`, `agent_tools` (none, read, write, send), `agent_approval`, `owner`.

The sample company is synthetic: 27 made-up accounts that share names with the login story builder's sample week, so the two tools tell one story.

## Run it

Python 3.10 or newer (tested on 3.13), no packages to install.

```bash
python webui.py                                  # web page at http://127.0.0.1:8775
python risk.py --sample
python risk.py accounts.csv --signins signins.csv --json
python -m unittest discover -s tests
```

It saves nothing. In the toolbox both actions are read-only.

## Limits

- **The weights are mine, not a standard.** They're chosen to rank sensibly and to be easy to argue with. Every number sits in `risk.py` with its reason, so a team can change them.
- **Multiplying is a simplification.** Real risk depends on how things combine (an admin with a leaked password and no MFA is worse than the sum of the parts), and the cap at 100 hides differences at the top. Fix savings are counted before the cap so they still show.
- **It only knows what's in the file.** A missing column falls back to the harmless default, which can make an account look safer than it is.
- **Scores about people can be misused.** Use them to fix accounts and settings, not to judge people. That's why it shows its reasons and gives credit for good habits.
