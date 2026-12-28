import contextlib
import io
import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import bench  # noqa: E402
import twins  # noqa: E402


class Data(unittest.TestCase):
    def test_shape(self):
        ps = twins.pairs()
        self.assertEqual(len(ps), 20)
        self.assertEqual({p["category"] for p in ps}, set(twins.CATEGORIES))
        for split in ("practice", "exam"):
            self.assertEqual(sorted(p["category"] for p in ps if p["split"] == split), sorted(twins.CATEGORIES))

    def test_only_safe_addresses(self):
        real = ("microsoft.com", "sharepoint.com", "sharepointonline.com", "paypal.com", "docusign.com", "docusign.net", "zoom.us", "gmail.com", "outlook.com")
        for e in twins.emails():
            for host in re.findall(r"(?:https?://|@)([\w.-]+\.\w+)", e["raw"]):
                self.assertTrue(host.endswith(".example") or host.endswith(real), host)
            for phone in re.findall(r"020 \d{4} \d{4}", e["raw"]):
                self.assertTrue(phone.startswith("020 7946 0"), phone)

    def test_labels_never_leak(self):
        out = json.dumps(bench.quiz())
        self.assertNotIn('"label"', out)
        self.assertNotIn('"pair"', out)
        self.assertNotIn(twins.pairs()[0]["tell"], out + bench.prompt("all")["text"])

    def test_ids_are_stable(self):
        self.assertEqual([e["id"] for e in twins.emails()], [f"E{i:02d}" for i in range(1, 41)])


class Scoring(unittest.TestCase):
    def test_lazy_detectors_score_nothing(self):
        for flag in (True, False):
            s = bench.score(bench._all_flags(lambda r: flag))
            self.assertEqual((s["pairs_right"], s["accuracy"]), (0, 50))

    def test_perfect_and_missing(self):
        perfect = {f"{p['id']}/{k}": k == "attack" for p in twins.pairs() for k in ("attack", "honest")}
        self.assertEqual(bench.score(perfect)["pairs_right"], 20)
        self.assertEqual(bench.score({})["accuracy"], 0)

    def test_first_run_is_frozen(self):
        d = next(x for x in bench.run()["detectors"] if x["key"] == "first")
        self.assertEqual((d["practice"]["pairs_right"], d["exam"]["pairs_right"], d["all"]["caught"], d["all"]["false_alarms"]), (3, 3, 11, 5))

    def test_analyser_has_not_got_worse(self):
        d = next(x for x in bench.run()["detectors"] if x["key"] == "now")
        self.assertGreaterEqual(d["practice"]["pairs_right"], 10)
        self.assertGreaterEqual(d["exam"]["pairs_right"], 4)


class Marking(unittest.TestCase):
    def test_formats(self):
        for text in ("E01 attack", "E1: attack", "- E01 - phishing", "**E01** malicious"):
            self.assertEqual(bench.mark(text)["answered"], 1, text)

    def test_full_marks(self):
        r = bench.mark("\n".join(f"{e['id']} {e['label']}" for e in twins.emails()))
        self.assertEqual((r["right"], r["pairs_right"], r["complete_pairs"], r["all"]["pairs_right"]), (40, 20, 20, 20))

    def test_exam_only(self):
        r = bench.mark("\n".join(f"{e['id']} {e['label']}" for e in twins.emails() if e["split"] == "exam"))
        self.assertEqual((r["pairs_right"], r["complete_pairs"], r["all"]), (10, 10, None))

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            bench.mark("no idea")
        with self.assertRaises(ValueError):
            bench.mark("x" * (bench.MAX_ANSWERS + 1))
        with self.assertRaises(TypeError):
            bench.mark(None)
        with self.assertRaises(ValueError):
            bench.prompt("everything")

    def test_prompt(self):
        p = bench.prompt("exam")
        self.assertEqual(p["count"], 20)
        self.assertEqual(p["text"].count("----- EMAIL "), 20)

    def test_cli(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(bench.main([]), 0)
        self.assertIn("Phishing analyser, now", out.getvalue())


if __name__ == "__main__":
    unittest.main()
