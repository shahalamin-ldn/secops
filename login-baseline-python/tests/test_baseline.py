import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import baseline as b  # noqa: E402

R = b.profile(b.sample_csv())
BY = {}
for r in R["results"]:
    BY.setdefault(r["user"], []).append(r)
H = "time,user,result,ip,location,device,user_agent\n"


class Sample(unittest.TestCase):
    def test_ranking(self):
        top = [r["user"] for r in R["results"][:5]]
        self.assertEqual(top[0], "d.kim")
        self.assertIn("svc-sync", top[:2])

    def test_personal_normal(self):
        self.assertEqual(BY["m.osei"][0]["score"], 0)   # 22:40 is normal for the night shift
        self.assertEqual(BY["r.patel"][0]["score"], 0)  # Dublin is one of their usual places
        self.assertEqual(min(r["score"] for r in BY["a.khan"]), 0)
        self.assertGreaterEqual(max(r["score"] for r in BY["a.khan"]), 30)

    def test_copycat_hour_still_caught(self):
        e = BY["e.lopez"][0]
        self.assertTrue(e["copycat"])
        self.assertGreaterEqual(e["score"], 30)

    def test_automation(self):
        self.assertTrue(R["profiles"]["svc-sync"]["regular"])
        on_time = [r for r in BY["svc-sync"] if r["score"] == 0]
        self.assertEqual(len(on_time), 24)
        self.assertFalse(R["profiles"]["a.khan"]["regular"])

    def test_learning_and_unknown(self):
        self.assertTrue(R["profiles"]["j.new"]["learning"])
        self.assertTrue(any("never seen" in w["why"] for w in BY["c.contractor"][0]["why"]))


class Input(unittest.TestCase):
    def test_test_from_and_errors(self):
        csv = H + "".join(f"2026-12-{d:02d}T09:00:00Z,a,success,192.0.2.1,London,LT,Edge\n" for d in range(1, 12))
        csv += "2026-12-12T03:00:00Z,a,success,192.0.2.1,London,LT,Edge\n"
        r = b.profile(csv, "2026-12-12")
        self.assertGreater(r["results"][0]["score"], 0)
        with self.assertRaises(ValueError):
            b.profile(csv, "2026-11-01")
        with self.assertRaises(ValueError):
            b.API["profile"]({"records": 3})


if __name__ == "__main__":
    unittest.main()
