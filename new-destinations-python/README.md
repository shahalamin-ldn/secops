# New outbound IP and domain tracker

A list of places our computers connected to today that they've never connected to before, with the odd ones first.

![The sample: an unapproved AI service called by a script at 3am](docs/screenshot.png)

## The 60-second explanation

- **Learn** every destination (domain, or IP when there's no name) from the history.
- **List today's first-seen destinations** per machine and score them:

| Signal | Points |
| --- | --- |
| Never seen from any machine | 35 (new for this machine only: 5) |
| A raw public IP with no name | +15 |
| Unusual port | +10 |
| 5 MB or more sent out | +20 |
| Connects on a timer (beaconing) | +25 |
| Looks like a familiar destination (`c0rp.example` vs `corp.example`) | +25 |
| Random-looking name | +15 |
| An AI service that isn't the approved one | +20 |
| Appeared on 5+ machines at once (a planned rollout) | −30 |

- Destinations are shown defanged (`[.]`) so nothing is clickable.

## The AI angle

AI agents call AI model APIs to decide their next step, and staff paste data into AI tools nobody approved. Either way, a machine talking to an AI service for the first time is worth a look, unless it's the approved one (the sample approves `ai-gateway.corp.example`). In the sample, a Python script on a marketing machine calls an unapproved model API every 17 seconds at 3am: it tops the list.

## Data in

Connection or DNS logs as CSV or JSON: `time`, `host`, `dest_domain`, `dest_ip`, `dest_port`, `bytes_out`, `process`. Approved AI domains are passed with `--approved-ai` (or `approved_ai` in the API). The sample is synthetic.

## Run it

```bash
python webui.py                     # web page at http://127.0.0.1:8784
python outbound.py                  # the sample in the terminal
python outbound.py conns.csv --approved-ai ai-gateway.corp.example
python -m unittest discover -s tests
```

Python 3.10 or newer (tested on 3.13). It saves nothing; in the toolbox it's read-only.

## Limits

- **New isn't bad.** People visit new sites all day; the scoring decides what's worth a look.
- **Cloud services share addresses**, so an attacker hosting on a big cloud provider may reuse a known IP; names help there.
- **AI services are recognised by a list and keywords** (`AI_SERVICE` in `outbound.py`). Add the ones your company uses.
- **"Today" is the last day in the data.**
