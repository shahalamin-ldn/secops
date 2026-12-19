"""Synthetic sample alerts. Made-up hosts, people and documentation-only IP addresses.
minutes_ago sets how long ago each was detected, so the clocks show every state at once."""

SAMPLE_ALERTS = [
    {"title": "Files on FIN-FS01 being renamed to .locked across shared drives (ransomware suspected)",
     "source": "EDR", "severity": "P1", "minutes_ago": 4},
    {"title": "Helpdesk AI assistant emailed the customer list to an outside address after reading a support ticket (prompt injection suspected)",
     "source": "AI gateway log", "severity": "P2", "minutes_ago": 26},
    {"title": "Unknown API key making thousands of calls to the company LLM gateway, several per second",
     "source": "AI gateway log", "severity": "P2", "minutes_ago": 41},
    {"title": "MFA fatigue: 23 push prompts, then an approval, for j.doe",
     "source": "Identity provider", "severity": "P2", "minutes_ago": 9},
    {"title": "Port scan from 203.0.113.50 against the DMZ web servers",
     "source": "Firewall", "severity": "P3", "minutes_ago": 300},
    {"title": "Phishing email reported by 4 users (payroll lookalike domain)",
     "source": "Mail gateway", "severity": "P3", "minutes_ago": 60},
    {"title": "USB storage device connected to the reception PC",
     "source": "EDR", "severity": "P4", "minutes_ago": 180},
]


def demo_text() -> str:
    return "\n".join(f"[{a['severity']}] {a['title']} (source: {a['source']}, {a['minutes_ago']} min ago)" for a in SAMPLE_ALERTS)
