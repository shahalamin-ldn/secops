import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import outbound as o  # noqa: E402

R = o.analyse(o.parse(o.sample_csv()), o.SAMPLE_APPROVED)
BY = {f["title"]: f for f in R["findings"]}
H = "time,host,dest_domain,dest_ip,dest_port,bytes_out,process\n"


def has(title, text):
    return any(text in w for w in BY[title]["why"])


class Sample(unittest.TestCase):
    def test_all_planted_found(self):
        self.assertEqual(R["findings"][0]["title"], "api[.]genai-models[.]example")
        self.assertTrue(has("198[.]51[.]100[.]77", "timer"))
        self.assertTrue(has("198[.]51[.]100[.]77", "raw IP"))
        self.assertTrue(has("login[.]c0rp[.]example", "Looks like corp.example"))
        self.assertTrue(has("xk7q9ztr2lmw4p[.]example", "random-looking"))
        self.assertTrue(has("198[.]51[.]100[.]9", "MB sent out"))

    def test_rollout_scored_down_and_approved_ai_quiet(self):
        self.assertLess(BY["app[.]new-saas[.]example"]["score"], 30)
        self.assertNotIn("ai-gateway[.]corp[.]example", BY)


class Logic(unittest.TestCase):
    def test_skeleton_and_ai(self):
        self.assertEqual(o._skeleton("c0rp.example"), o._skeleton("corp.example"))
        self.assertTrue(o.AI_SERVICE.search("api.anthropic.com"))
        self.assertFalse(o.AI_SERVICE.search("mail.corp.example"))

    def test_needs_history(self):
        with self.assertRaises(ValueError):
            o.analyse(o.parse(H + "2026-12-01T10:00:00Z,h,a.example,,443,1,x\n"))

    def test_bad(self):
        for bad in ("", H + "2026-12-01T10:00:00Z,h,,,443,1,x\n", H + "soon,h,a.example,,443,1,x\n"):
            with self.assertRaises(ValueError):
                o.parse(bad)


if __name__ == "__main__":
    unittest.main()
