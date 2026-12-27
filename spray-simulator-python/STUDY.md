# Study guide: Password spray simulator (local lab)

## In one sentence

It runs four styles of password spraying against a pretend login service, then scores six detections on what they caught and what slipped through.

## The analogy

A practice burglar trying common keys on a fake front door to test the alarms. One burglar tries every door at once, one hides in a crowd, one tries one door a day, and one studies the household first and only comes during office hours.

## How it works

1. **The pretend login service** has 40 made-up accounts, a lockout rule (5 failures in 15 minutes) and MFA on every account except one service account. It exists only in memory.
2. **Four attacks** in simulated time:
   - **Burst:** every account, two common passwords, two minutes, one address.
   - **Rotating:** the same, spread across 37 addresses.
   - **Low and slow:** one guess per account every couple of hours, over days.
   - **AI-adaptive:** guesses built from the company name and season (`ExampleLtd2026!`), backs off at lockouts, keeps office hours, signs in from each victim's own city.
3. **Six detections** are scored against each attack.

## Words to know

- **Password spraying:** trying a few common passwords on many accounts.
- **Lockout:** blocking an account after too many wrong passwords.
- **Residential proxy:** sending traffic through many home internet connections to look like different people.
- **Detection:** a rule that raises an alert.
- **Banned-password list:** passwords nobody is allowed to choose, like the company name.

## The AI-agent angle

- The AI-adaptive attacker is the one that breaks in with a company-name password the others never try.
- It deliberately behaves like a normal user: office hours, local city, normal browser.
- **MFA is what saves the day:** every break-in is the one service account without it.

## Its limits

- Everything is simulated; no real network or service is touched.
- Real attackers have more tricks than four styles.
- Detection thresholds are judgement calls.

## Try it

1. Press **Run all four attacks** and read which detections caught which attack.
2. Why do lockouts never fire?
3. Which single detection catches all four?

## Check yourself

Q: Why do lockouts never catch a password spray?
A: Spraying tries only one or two passwords per account, staying under the lockout limit.

Q: What made the AI-adaptive attacker successful?
A: It guessed a password based on the company name and season, and blended in with normal behaviour.

Q: What single control would have stopped every break-in?
A: MFA on every account, including the service account.
