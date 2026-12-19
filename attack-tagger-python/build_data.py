#!/usr/bin/env python3
"""Build the small lookup tables the tagger ships with from MITRE's official data.

You only need this to refresh the data. The repository already contains the
output in data/. Inputs are MITRE's own files:

  ATT&CK (STIX JSON):
    https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
  ATLAS (YAML, v6 format):
    https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-<release>.yaml

Usage:
  python build_data.py --attack enterprise-attack.json --atlas ATLAS-2026.11.yaml

ATLAS is read with PyYAML (pip install pyyaml). The tagger itself needs no packages.
The downloaded files are treated as untrusted input: they are only parsed as data,
never executed, and only fields we know about are copied out.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
_CITATION = re.compile(r"\(Citation:[^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_TAGS = re.compile(r"</?code>|<br\s*/?>")
_SENTENCE_END = re.compile(r"(?<=[a-z0-9\)])\.(?:\s|$)")
MAX_SUMMARY = 240


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def summarise(description: str) -> str:
    """First sentence of a MITRE description, without citations or markdown."""
    text = _CITATION.sub("", description or "")
    text = _LINK.sub(r"\1", text)
    text = _TAGS.sub("", text)
    text = " ".join(text.split())
    m = _SENTENCE_END.search(text)
    first = text[: m.start() + 1] if m else text
    if len(first) > MAX_SUMMARY:
        first = first[: MAX_SUMMARY - 1].rstrip() + "…"
    return first


def build_attack(path: Path) -> dict:
    objects = json.loads(path.read_text(encoding="utf-8"))["objects"]
    live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")  # noqa: E731

    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactic_objs = {o["id"]: o for o in objects if o["type"] == "x-mitre-tactic" and live(o)}
    tactics = []
    for ref in matrix["tactic_refs"]:
        t = tactic_objs.get(ref)
        if t:
            tactics.append({
                "id": t["external_references"][0]["external_id"],
                "shortname": t["x_mitre_shortname"],
                "name": t["name"],
                "summary": summarise(t.get("description", "")),
            })

    techniques = {}
    for o in objects:
        if o["type"] != "attack-pattern" or not live(o):
            continue
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ref or not ref.get("external_id", "").startswith("T"):
            continue
        tid = ref["external_id"]
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack"],
            "parent": tid.split(".")[0] if "." in tid else None,
            "summary": summarise(o.get("description", "")),
            "url": ref.get("url", f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"),
        }
    # MITRE records which technique replaced a retired one ("revoked-by"). Follow the chain
    # so an old ID in a report can be pointed at today's ID.
    by_stix = {o["id"]: o for o in objects if o["type"] == "attack-pattern"}

    def ext_id(o):
        ref = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        return ref.get("external_id") if ref else None

    successor = {r["source_ref"]: r["target_ref"] for r in objects
                 if r["type"] == "relationship" and r.get("relationship_type") == "revoked-by"
                 and r["source_ref"] in by_stix and r["target_ref"] in by_stix}
    renumbered = {}
    for src, dst in successor.items():
        old_id, hops = ext_id(by_stix[src]), 0
        while dst in successor and hops < 5:
            dst, hops = successor[dst], hops + 1
        new_id = ext_id(by_stix[dst])
        if old_id and new_id and old_id != new_id and new_id in techniques and old_id not in techniques:
            renumbered[old_id] = new_id
    return {
        "meta": {
            "name": collection.get("name", "Enterprise ATT&CK"),
            "version": collection.get("x_mitre_version"),
            "source_file": "enterprise-attack.json (mitre-attack/attack-stix-data)",
            "source_sha256": sha256(path),
            "built": date.today().isoformat(),
            "notice": "© The MITRE Corporation. This work is reproduced and distributed with the permission of "
                      "The MITRE Corporation. See NOTICE.md.",
        },
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "renumbered": dict(sorted(renumbered.items())),
    }


def build_atlas(path: Path) -> dict:
    import yaml  # only needed to refresh the data

    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    rels = doc["relationships"]
    tactics_raw = doc["tactics"]

    def relations(tid: str, kind: str) -> list[str]:
        return [r["target"] for r in rels.get(tid, {}).get(kind, [])]

    techniques = {}
    for tid, o in doc["techniques"].items():
        if o.get("object-type") != "technique":
            continue
        parents = relations(tid, "specializes")
        techniques[tid] = {
            "name": o["name"],
            "tactics": [t for t in relations(tid, "achieves") if t in tactics_raw],
            "parent": parents[0] if parents else None,
            "summary": summarise(o.get("description", "")),
            "url": f"https://atlas.mitre.org/techniques/{tid}",
            "maturity": o.get("maturity"),
        }
    # A sub-technique inherits its parent's tactic when none is listed.
    for tid, t in techniques.items():
        if not t["tactics"] and t["parent"] in techniques:
            t["tactics"] = list(techniques[t["parent"]]["tactics"])

    tactics = [{"id": tid, "shortname": tid, "name": o["name"], "summary": summarise(o.get("description", ""))}
               for tid, o in tactics_raw.items()]
    collection = doc["collection"]
    return {
        "meta": {
            "name": collection.get("name", "ATLAS"),
            "version": collection.get("version"),
            "source_file": f"ATLAS-{collection.get('version')}.yaml (mitre-atlas/atlas-data)",
            "source_sha256": sha256(path),
            "built": date.today().isoformat(),
            "notice": "© 2021-2026 MITRE. Licensed under the Apache License 2.0. See NOTICE.md.",
        },
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
    }


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--attack", type=Path, required=True, help="enterprise-attack.json from MITRE")
    p.add_argument("--atlas", type=Path, required=True, help="ATLAS-<release>.yaml (v6 format) from MITRE")
    p.add_argument("--out", type=Path, default=HERE / "data")
    args = p.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    for name, builder, src in (("attack", build_attack, args.attack), ("atlas", build_atlas, args.atlas)):
        data = builder(src)
        target = args.out / f"{name}.json"
        target.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=False) + "\n",
                          encoding="utf-8")
        print(f"{name}: {len(data['techniques'])} techniques, {len(data['tactics'])} tactics, "
              f"version {data['meta']['version']} -> {target} ({target.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
