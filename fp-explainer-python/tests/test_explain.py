import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import explain as x  # noqa: E402


def levels(r):
    return [c["level"] for c in r["checks"]]


class Samples(unittest.TestCase):
    def test_good_notes(self):
        for name in ("scanner", "eicar"):
            r = x.explain(x.SAMPLES[name])
            self.assertTrue(r["allowed"], name)
            self.assertIn("Evidence checked:", r["note"])
            self.assertIn("What would have made it real", r["note"])

    def test_fake_redteam_is_refused(self):
        r = x.explain(x.SAMPLES["fake-redteam"])
        self.assertFalse(r["allowed"])
        self.assertIsNone(r["note"])
        self.assertEqual(levels(r).count("block"), 2)

    def test_note_is_defanged(self):
        note = x.explain(x.SAMPLES["scanner"])["note"]
        self.assertIn("10.20.0[.]15", note)
        self.assertNotIn("10.20.0.15", note)


class Rules(unittest.TestCase):
    def base(self, **kw):
        req = copy.deepcopy(x.SAMPLES["eicar"])
        req.update(kw)
        return req

    def test_no_evidence(self):
        self.assertFalse(x.explain(self.base(evidence=[]))["allowed"])

    def test_p1_needs_a_second_person(self):
        req = self.base()
        req["alert"]["severity"] = "P1"
        self.assertFalse(x.explain(req)["allowed"])

    def test_user_confirmation_without_callback(self):
        r = x.explain(self.base(reason="user-confirmed", evidence=[{"type": "user-chat", "detail": "said it was them"}]))
        self.assertFalse(r["allowed"])
        self.assertTrue(any("cloned voice" in c["text"] for c in r["checks"]))

    def test_machine_speed_tag_warns(self):
        req = self.base()
        req["alert"]["tags"] = ["machine_speed"]
        self.assertIn("warn", levels(x.explain(req)))

    def test_bad_input(self):
        for bad in ({}, {"alert": {"rule": "x"}, "reason": "because"}, {"alert": {"rule": "x"}, "reason": "test", "evidence": [{"type": "vibes"}]}, "x"):
            with self.assertRaises(ValueError):
                x.explain(bad)


if __name__ == "__main__":
    unittest.main()
