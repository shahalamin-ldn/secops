"""The site's doc reader: the threat model page and the system card must stay in step with the docs."""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import mdlite  # noqa: E402

DOCS = HERE.parent / "toolbox" / "docs"


class ThreatModel(unittest.TestCase):
    def test_every_threat_parses_with_a_known_status(self):
        d = mdlite.threats((DOCS / "threat-model.md").read_text(encoding="utf-8"))
        self.assertEqual([t["id"] for t in d["threats"]], [f"T{i}" for i in range(1, 17)])
        self.assertTrue(all(t["status"] in ("covered", "partial", "gap") for t in d["threats"]))
        self.assertTrue(all(t["defence"] and t["owasp"] for t in d["threats"]))
        self.assertGreaterEqual(len(d["boundaries"]), 4)

    def test_score_line_matches_the_statuses(self):
        d = mdlite.threats((DOCS / "threat-model.md").read_text(encoding="utf-8"))
        n = {s: sum(t["status"] == s for t in d["threats"]) for s in ("covered", "partial", "gap")}
        self.assertTrue(d["score"].startswith(f"{n['covered']} covered, {n['partial']} partial, {n['gap']} gap"), d["score"])


class Rendering(unittest.TestCase):
    def test_system_card_renders(self):
        html = mdlite.to_html((DOCS / "system-card.md").read_text(encoding="utf-8"), {"threat-model.md": "../threat-model/"})
        self.assertIn("<h1", html)
        self.assertIn('href="../threat-model/"', html)
        self.assertNotIn("<thead><tr><th>What it is", html)

    def test_doc_text_cannot_inject_html(self):
        out = mdlite.to_html('Hello <script>alert(1)</script> [x](javascript:alert(1))\n\n| a | b |\n| --- | --- |\n| <img src=x onerror=y> | ok |')
        self.assertNotIn("<script>", out)
        self.assertNotIn("<img", out)
        self.assertNotIn('href="javascript', out)


if __name__ == "__main__":
    unittest.main()
