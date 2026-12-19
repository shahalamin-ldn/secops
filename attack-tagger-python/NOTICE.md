# Notice and attribution

This tool ships a compact copy of two MITRE knowledge bases in `data/`. Rebuild with `build_data.py`.

## MITRE ATT&CK

`data/attack.json` is derived from Enterprise ATT&CK v20.1 (`enterprise-attack.json` from mitre-attack/attack-stix-data).
Source SHA-256: `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Terms of use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

## MITRE ATLAS

`data/atlas.json` is derived from ATLAS release 2026.11 (`ATLAS-2026.11.yaml` from mitre-atlas/atlas-data).
Source SHA-256: `e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce`

Copyright 2021-2026 MITRE. Licensed under the Apache License, Version 2.0: https://www.apache.org/licenses/LICENSE-2.0

The data was reduced to the fields this tool needs (IDs, names, short descriptions, tactics, parent links).

## Not by MITRE

The phrase lists in `hints.py` are my own mapping from everyday wording to technique IDs. MITRE has not reviewed or endorsed them.
