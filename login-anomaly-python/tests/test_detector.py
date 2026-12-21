import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import detector  # noqa: E402
import webui  # noqa: E402

SAMPLE = (HERE / "logins.csv").read_text(encoding="utf-8")
HEADER = "timestamp,username,result\n"


def csv_of(*rows):
    return HEADER + "\n".join(",".join(r) for r in rows) + "\n"


class TheBrief(unittest.TestCase):
    """Step 3 of the project, as automatic checks."""

    def test_flags_the_user_with_five_failures_in_one_hour(self):
        alerts = detector.analyse(SAMPLE)["alerts"]
        self.assertEqual([(a["username"], a["hour"], a["failures"]) for a in alerts], [("jonas.ek", "2026-12-21 09:00", 5)])

    def test_alert_disappears_when_one_failure_becomes_a_success(self):
        flipped = SAMPLE.replace("09:18:05,jonas.ek,failure", "09:18:05,jonas.ek,success")
        self.assertEqual(detector.analyse(flipped)["alerts"], [])

    def test_script_prints_the_alert(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = detector.main([str(HERE / "logins.csv")])
        self.assertEqual(code, 1)
        self.assertIn("ALERT: jonas.ek had 5 failed logins", out.getvalue())


class TheRule(unittest.TestCase):
    def test_four_failures_is_not_enough(self):
        rows = [("2026-12-21 09:0%d:00" % i, "a", "failure") for i in range(4)]
        self.assertEqual(detector.analyse(csv_of(*rows))["alerts"], [])

    def test_failures_are_counted_per_user(self):
        rows = [("2026-12-21 09:0%d:00" % i, "a" if i % 2 else "b", "failure") for i in range(8)]
        self.assertEqual(detector.analyse(csv_of(*rows))["alerts"], [])

    def test_failures_are_counted_per_clock_hour(self):
        rows = [("2026-12-21 09:5%d:00" % i, "a", "failure") for i in range(3)] + \
               [("2026-12-21 10:0%d:00" % i, "a", "failure") for i in range(3)]
        result = detector.analyse(csv_of(*rows))
        self.assertEqual(result["alerts"], [])
        # ...which is the rule's known blind spot, so the tool points it out.
        self.assertEqual(len(result["near_misses"]), 1)
        self.assertEqual(result["near_misses"][0]["failures"], 6)

    def test_usernames_are_matched_case_insensitively(self):
        rows = [("2026-12-21 09:0%d:00" % i, "Jonas.Ek" if i % 2 else "jonas.ek", "failure") for i in range(5)]
        self.assertEqual(len(detector.analyse(csv_of(*rows))["alerts"]), 1)

    def test_the_alert_is_high_risk(self):
        self.assertEqual(detector.analyse(SAMPLE)["alerts"][0]["risk"], "high")


class BadInput(unittest.TestCase):
    def test_rejects_bad_files(self):
        for text in ("a,b,c\n1,2,3\n", HEADER + "yesterday,a,failure\n", HEADER + "2026-12-21 09:00:00,a,maybe\n"):
            with self.assertRaises(ValueError):
                detector.analyse(text)

    def test_web_api_rejects_bad_requests(self):
        for body in ({}, {"csv": ""}, {"csv": SAMPLE, "threshold": 1}, {"csv": SAMPLE, "threshold": "5"}, {"csv": "x" * 500_001}):
            self.assertEqual(webui.run_action("analyse", body)[0], 400, body)

    def test_sample_served_to_the_page_is_the_full_sample(self):
        self.assertEqual(webui.demo_text(), (HERE / "logins_v2.csv").read_text(encoding="utf-8"))

    def test_web_api_answers(self):
        self.assertEqual(webui.run_action("analyse", {"csv": SAMPLE})[0], 200)


if __name__ == "__main__":
    unittest.main()
