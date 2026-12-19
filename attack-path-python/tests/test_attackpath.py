import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import attackpath as a  # noqa: E402


class Paths(unittest.TestCase):
    def test_samples_are_valid(self):
        for name, s in a.SAMPLES.items():
            r = a.build(s["steps"], s["title"])
            self.assertEqual(r["warnings"], [], name)
            self.assertEqual(len(r["steps"]), len(s["steps"]))

    def test_ai_path(self):
        r = a.build(a.SAMPLES["hijacked-ai-agent"]["steps"])
        self.assertEqual(r["ai_steps"], 3)
        self.assertEqual(r["gaps"], ["Step 4 (T1213 Data from Information Repositories)"])
        self.assertEqual(len(r["navigator"]["techniques"]), 2)  # ATLAS steps left out of the Navigator layer

    def test_tactic_check(self):
        r = a.build([{"technique": "T1566.002", "tactic": "attack:impact"}])
        self.assertTrue(r["warnings"])
        self.assertEqual(r["steps"][0]["tactic"], "initial-access")

    def test_coverage_prefixes(self):
        self.assertIn("Login story builder", a.coverage("T1110.003"))
        self.assertEqual(a.coverage("T1003.001"), [])

    def test_bad(self):
        for bad in ([], [{"technique": "T9999"}], [{"technique": "rm -rf"}], ["x"], [{"technique": "T1566"}] * 31):
            with self.assertRaises(ValueError):
                a.build(bad)

    def test_notes_cleaned(self):
        r = a.build([{"technique": "T1566", "note": "<b>see http://x.example</b>"}])
        self.assertEqual(r["steps"][0]["note"], "bsee hxxp://x.example/b")

    def test_catalog(self):
        c = a.catalog()
        self.assertIn("attack:stealth", c["techniques"])
        self.assertTrue(any(t["framework"] == "atlas" for t in c["tactics"]))


if __name__ == "__main__":
    unittest.main()
