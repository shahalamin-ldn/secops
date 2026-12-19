import itertools
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scenarios as s  # noqa: E402


class Safety(unittest.TestCase):
    def test_every_combination_is_labelled_and_harmless(self):
        for ch, pre, diff, aud in itertools.product(s.CHANNELS, s.PRETEXTS, s.DIFFICULTY, s.AUDIENCES):
            r = s.build(ch, pre, diff, aud)
            self.assertTrue(r["message"].startswith(s.LABEL), (ch, pre))
            self.assertNotRegex(r["message"], r"https?://")  # links are defanged
            for link in re.findall(r"hxxps?://\S+", r["message"]):
                self.assertIn("[.]invalid", link)  # and on the reserved .invalid domain
            self.assertGreaterEqual(len(r["flags"]), 4)

    def test_inputs_are_fixed_choices(self):
        for bad in (("email", "mfa-reset", "hard", "Jane Smith at RealBank"), ("letter", "mfa-reset", "hard", "everyone"), ("email", "custom", "hard", "everyone")):
            with self.assertRaises(ValueError):
                s.build(*bad)


class Content(unittest.TestCase):
    def test_hard_has_no_typos_and_says_so(self):
        easy, hard = s.build("email", "mfa-reset", "easy"), s.build("email", "mfa-reset", "hard")
        self.assertIn("employe,", easy["message"])
        self.assertNotIn("employe,", hard["message"])
        self.assertTrue(any("Judge the request" in f for f in hard["flags"]))

    def test_voice_and_video(self):
        r = s.build("video", "ceo-payment", "hard", "finance")
        self.assertTrue(any("faked" in f for f in r["flags"]))
        self.assertTrue(any("cloning" in a for a in r["ai"]))


if __name__ == "__main__":
    unittest.main()
