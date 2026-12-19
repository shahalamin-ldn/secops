# Social engineering scenario generator

Clearly labelled, fictional scam scenarios for awareness training: pick a channel, a cover story, a difficulty and an audience, and get a scenario card to practise on.

![A hard IT-support scenario with the red flags revealed](docs/screenshot.png)

## The 60-second explanation

- **Channels:** email, text message, phone call, chat message, video call.
- **Cover stories:** IT asking you to confirm your sign-in, HR asking for new bank details, an urgent confidential payment from the CEO, a supplier's "new bank details", a parcel redelivery fee, a shared document that needs a sign-in, and an invitation to connect a new AI assistant.
- **Difficulty:** easy (spelling mistakes and odd greetings), medium (polished, your first name), hard (flawless, mentions a real-sounding project).
- **Each card has** the message or call script, the red flags explained, what to do, and questions to talk about. **Quiz mode** hides the red flags until people have tried to spot them.

## Safety is built in

- Every scenario is about a fictional company (Example Ltd) and invented people.
- Every message starts with **[TRAINING SCENARIO: fictional, for awareness practice only]**.
- Links use the reserved `.invalid` domain and are defanged (`hxxps`, `[.]`), so they can't work.
- The inputs are fixed choices: there's no box to type a real person's name, a real company or a real link. The tests try every combination and check all of this.

## The AI angle

- **Hard mode has none of the old tells.** AI writes flawless, personal messages at scale, using details from social media and earlier leaks. The first red flag in hard mode says it plainly: judge the request, not the writing.
- **Voices and faces can be faked.** Phone and video scenarios teach that "I recognised their voice" is no longer proof, and to agree checks for real requests in advance: call back on a known number, a second approver.
- **AI rollouts are a fresh cover story.** People expect permission prompts from new AI tools, so a fake "connect your account" request feels routine, and app access survives a password change.

## Run it

```bash
python webui.py                     # web page at http://127.0.0.1:8790
python scenarios.py --channel phone --pretext supplier-bank --difficulty hard --audience finance
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox both actions are read-only.

## Limits

- **For awareness sessions, not phishing campaigns.** It makes cards to discuss, not emails to send to staff. Real simulated-phishing programmes need consent, HR involvement and a proper platform.
- **The scenarios are templates**, so a group that plays a lot will start to recognise them.
