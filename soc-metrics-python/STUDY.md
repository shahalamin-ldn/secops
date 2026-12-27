# Study guide: SOC metrics

## In one sentence

The morning numbers for a security team, with the headline question: are we faster than the attacker?

## The analogy

A football manager reading the match stats on Monday morning. Not just "did we win", but how quickly did we react when the other team broke forward, and were we slower in the second half?

## How it works

1. **The usual numbers:** how many alerts came in and how serious, time to acknowledge, time to resolve, deadlines missed, false alarm rate.
2. **The speed gap is the headline:** your median time to pick up P1/P2 alerts next to attacker breakout times (29 minutes on average in 2025, the fastest 27 seconds).
3. **When alerts arrive:** an hour-by-day heatmap, and how much slower the team is at night and weekends.
4. **Machine-speed bursts:** 20+ alerts from one rule in ten minutes.
5. **Noisy rules** (80% false alarms) are marked "tune me".
6. Exports a morning report and daily CSV.

## Words to know

- **SOC (security operations centre):** the team that watches for and responds to attacks.
- **MTTA / MTTR:** mean time to acknowledge / resolve.
- **Median:** the middle value; less swayed by extremes than the average.
- **90th percentile:** the time 90% of alerts are handled within.
- **Breakout time:** how long before an attacker spreads from the first machine.
- **Heatmap:** a grid coloured by how many things happened in each slot.

## The AI-agent angle

- AI-enabled attackers ran 89% more operations in 2025, and machines don't wait for office hours, so night and weekend response times matter.
- A burst of alerts at machine pace is what scripts and AI agents look like.
- Noise hides attackers: a rule people have learned to ignore is the perfect place to hide.

## Its limits

- Metrics measure speed, not quality: a fast wrong decision still looks good.
- The data is synthetic.
- Breakout figures are industry averages, not your attackers.

## Try it

1. Load the **Synthetic month** and read the speed gap. Is the team faster than the attacker?
2. Look at the heatmap. When are responses slowest?
3. Find a rule marked "tune me".

## Check yourself

Q: Why compare response time with breakout time?
A: If the attacker spreads before anyone picks up the alert, meeting your own SLA doesn't help.

Q: Why use the median rather than the average?
A: A few very slow alerts would drag the average; the median shows the typical case.

Q: Why does a noisy rule matter for security?
A: People learn to ignore it, so a real attack hiding in it gets ignored too.
