import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import privs as p  # noqa: E402


class Sample(unittest.TestCase):
    def test_sample_report(self):
        r = p.report(dict(p.SAMPLE))
        titles = [f["title"] for f in r["findings"]]
        self.assertEqual(titles[0], "Can use sudo without a password")
        self.assertIn("Member of docker", titles)
        self.assertEqual(titles[-1], "What an AI agent running as you could do")
        self.assertTrue(any("prompt injection" in w for w in r["findings"][-1]["why"]))


class Live(unittest.TestCase):
    def test_gather_never_reads_secret_values(self):
        os.environ["SECOPS_TEST_API_TOKEN"] = "super-secret-value-123"
        try:
            facts = p.gather()
            text = json.dumps(p.report(facts))
            self.assertIn("SECOPS_TEST_API_TOKEN", text)
            self.assertNotIn("super-secret-value-123", text)
        finally:
            del os.environ["SECOPS_TEST_API_TOKEN"]

    def test_saved_report_round_trip(self):
        r = p.API["analyse"]({"records": json.dumps(p.SAMPLE)})
        self.assertEqual(r["findings"][0]["title"], "Can use sudo without a password")
        for bad in ("nope", "[]", '{"x":1}'):
            with self.assertRaises(ValueError):
                p.API["analyse"]({"records": bad})

    def test_discover_is_blocked_for_agents(self):
        card = json.loads((Path(p.__file__).parent / "tool.json").read_text())
        self.assertEqual(next(a for a in card["actions"] if a["name"] == "discover")["effect"], "secret")


if __name__ == "__main__":
    unittest.main()
