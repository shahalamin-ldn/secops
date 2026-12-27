"""Every tool with a web page has a study guide, with every section, and it renders safely."""

import sys
import unittest
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
REPO = SITE.parent
sys.path.insert(0, str(SITE))
import study  # noqa: E402


class StudyGuides(unittest.TestCase):
    def tools(self):
        return sorted(p.parent for p in REPO.glob("*/tool.json") if (p.parent / "ui").is_dir())

    def test_every_tool_has_a_complete_guide(self):
        self.assertGreater(len(self.tools()), 30)
        for folder in self.tools():
            with self.subTest(tool=folder.name):
                guide = folder / "STUDY.md"
                self.assertTrue(guide.exists(), "missing STUDY.md")
                md = guide.read_text(encoding="utf-8")
                self.assertEqual(study.missing(md), [])
                self.assertGreaterEqual(md.count("\nQ: "), 3, "needs at least three self-test questions")
                self.assertEqual(md.count("\nQ: "), md.count("\nA: "), "every question needs an answer")

    def test_markup_is_escaped(self):
        out = study.render("# Study guide: x\n\n## In one sentence\n\n<script>alert(1)</script> **b** `c`\n\n## Check yourself\n\nQ: <img src=x>\nA: ok\n")
        self.assertNotIn("<script>", out)
        self.assertNotIn("<img", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("<b>b</b>", out)
        self.assertIn('<details class="study-q"><summary>&lt;img src=x&gt;</summary>', out)

    def test_only_safe_links(self):
        out = study.render("# t\n\n## In one sentence\n\n[bad](javascript:alert(1)) [good](https://example.com)\n")
        self.assertNotIn('href="javascript', out)
        self.assertIn('href="https://example.com"', out)

    def test_lists(self):
        out = study.blocks(["1. one", "2. two", "", "- a", "- b"])
        self.assertIn("<ol><li>one</li><li>two</li></ol>", out)
        self.assertIn("<ul><li>a</li><li>b</li></ul>", out)


if __name__ == "__main__":
    unittest.main()
