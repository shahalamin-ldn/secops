import socket
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import spray as s  # noqa: E402


class NoNetwork(unittest.TestCase):
    def test_simulation_never_opens_a_socket(self):
        real = socket.socket

        def refuse(*a, **k):
            raise AssertionError("the simulator tried to open a socket")

        socket.socket = refuse
        try:
            s.all_styles()
        finally:
            socket.socket = real


class Results(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = s.all_styles()
        cls.m = {row[0]: row[1:] for row in cls.r["table"]["rows"]}

    def test_noisy_vs_patient(self):
        self.assertEqual(self.m["Burst from one address"][0], "caught")      # per-address catches the burst
        self.assertEqual(self.m["Rotating addresses"][0], "missed")          # but not rotation
        self.assertEqual(self.m["Low and slow"][2], "missed")                # the 10-minute campaign window misses slow
        self.assertEqual(self.m["AI-adaptive"][2], "missed")
        self.assertEqual(self.m["AI-adaptive"][3], "caught")                 # company-wide daily rate still sees it

    def test_mfa_is_what_saves_the_day(self):
        for sim in (s.simulate(x) for x in s.STYLES):
            self.assertEqual(sim["broke_in"], ["svc-reporting"])  # the one account without MFA
        self.assertIn("j.okafor", s.simulate("ai-adaptive")["guessed"])  # company-name password guessed

    def test_log_feeds_other_tools(self):
        csv = s.API["log"]({"style": "burst"})["csv"]
        built = s.story.build(csv)
        self.assertTrue(built["campaigns"])

    def test_bad(self):
        with self.assertRaises(ValueError):
            s.run_attack("nope")
        with self.assertRaises(ValueError):
            s.API["analyse"]({"records": 5})


if __name__ == "__main__":
    unittest.main()
