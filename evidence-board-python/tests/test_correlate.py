import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import correlate as c  # noqa: E402

R = c.correlate(json.dumps(c.SAMPLE))


class Sample(unittest.TestCase):
    def test_threads_and_noise(self):
        self.assertEqual([len(t["items"]) for t in R["cases"]], [7, 4])
        self.assertEqual(sorted(R["loose"]), ["E12", "E13"])

    def test_pivots(self):
        first = R["cases"][0]["pivots"][0]
        self.assertEqual((first["kind"], first["value"]), ("user", "p.shah"))
        values = {p["value"] for p in R["cases"][1]["pivots"]}
        self.assertTrue({"fin-laptop-07", "198.51.100.77"} <= values)

    def test_email_links_to_person(self):
        e1 = next(i for i in R["items"] if i["id"] == "E1")
        self.assertIn(("user", "p.shah"), {(e["kind"], e["value"]) for e in e1["entities"]})

    def test_ai_angles(self):
        t = R["cases"][0]
        self.assertIn("helpdesk-assistant", t["actors"])
        self.assertEqual(t["machine_speed"], 2)
        self.assertIn("E6", t["talks_to_ai"])
        self.assertTrue(any("AI agent" in s for s in t["summary"]))

    def test_output_is_defanged(self):
        self.assertNotIn("https://corp-helpdesk", json.dumps(R["items"]))


class Input(unittest.TestCase):
    def test_csv_and_fallback(self):
        csv = "time,source,text\n2026-12-01T10:00:00Z,a,seen 192.0.2.5\n2026-12-01T10:05:00Z,b,also 192.0.2.5\n"
        self.assertEqual(len(c.correlate(csv)["cases"]), 1)
        saved, c._ioc = c._ioc, None
        try:
            self.assertEqual(len(c.correlate(csv)["cases"]), 1)
        finally:
            c._ioc = saved

    def test_bad(self):
        for bad in ("", "[1]", "time,text\nsoon,x\n", '[{"text":"no time"}]'):
            with self.assertRaises(ValueError):
                c.correlate(bad)

    def test_api_accepts_a_list(self):
        r = c.API["correlate"]({"evidence": [{"time": "2026-12-01T10:00:00Z", "user": "a"}, {"time": "2026-12-01T10:01:00Z", "user": "a"}]})
        self.assertEqual(len(r["cases"]), 1)


if __name__ == "__main__":
    unittest.main()
