"""Synthetic sample data. Documentation-only IP ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and made-up .example names. Nothing here is real."""

SAMPLE_ENTRIES = [
    {"type": "ip", "value": "192.0.2.10", "reason": "Nightly backup server pulls files from every host at 02:00.",
     "owner": "infra-team", "days": 180, "ticket": "CHG-1042"},
    {"type": "cidr", "value": "198.51.100.0/28", "reason": "Office VPN exit addresses, confirmed with the network team.",
     "owner": "network-team", "days": 90, "ticket": "CHG-1077"},
    {"type": "domain", "value": "payroll-partner.example", "reason": "Payroll supplier portal used by finance every month.",
     "owner": "finance-ops", "days": 120, "ticket": "VND-311"},
    {"type": "domain", "value": "*.updates.vendor-av.example", "reason": "Antivirus signature updates from the vendor's mirrors.",
     "owner": "endpoint-team", "days": 90},
    {"type": "hash", "value": "4f3c2a9be1d75e0c6a8b9f1d2e3c4b5a69788766554433221100ffeeddccbbaa",
     "reason": "Approved build of the internal inventory agent, v3.2.", "owner": "it-support", "days": 60},
    {"type": "user", "value": "svc_backup", "reason": "Backup service account logs on to servers outside working hours.",
     "owner": "infra-team", "days": 90},
    # The next three were saved despite warnings, to show the blind spots the checks catch.
    {"type": "domain", "value": "*.blob.core.windows.net", "reason": "Marketing team downloads campaign assets from cloud storage.",
     "owner": "marketing-it", "days": 90},
    {"type": "domain", "value": "api.openai.com", "reason": "Developers testing AI features asked for it to stop alerting.",
     "owner": "dev-team", "days": 30},
    {"type": "process", "value": "powershell.exe", "reason": "Admin scripts kept tripping the endpoint alerts.",
     "owner": "it-support", "days": 30},
]


def demo_text() -> str:
    return """ALERT BATCH 2026-12-19 (synthetic training data)

1. Outbound SMB from 192.0.2.10 to 30 workstations at 02:03.
2. Login to the payroll portal at payroll-partner.example from 198.51.100.7.
3. Email link to hxxps://payro11-partner[.]example/login clicked by two finance users.
4. Another link: https://\u0440\u0430yroll-partner.example/invoice (note the first two letters).
5. 2.1 GB uploaded to campaign-assets-7731.blob.core.windows.net from a finance laptop.
6. A workstation sent 40 MB to api.openai.com overnight using an API key nobody recognises.
7. File with SHA-256 4f3c2a9be1d75e0c6a8b9f1d2e3c4b5a69788766554433221100ffeeddccbbaa ran on 12 hosts.
8. Unknown file 9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9 ran from C:\\Users\\Public\\.
9. Beacon every 60 seconds to 203.0.113.50.
"""
