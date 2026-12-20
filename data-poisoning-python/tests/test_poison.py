import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import poison  # noqa: E402
import webui  # noqa: E402

RUN = poison.experiment(flips=12, backdoor=20)


class Attack(unittest.TestCase):
    def test_backdoor_works_while_accuracy_barely_moves(self):
        clean, bad = RUN["models"]["clean"], RUN["models"]["poisoned"]
        self.assertGreaterEqual(bad["backdoor_success"], 90)   # the trigger waves phishing through
        self.assertLessEqual(clean["backdoor_success"], 5)     # it does nothing to the clean filter
        self.assertGreaterEqual(bad["accuracy"], 95)           # and normal accuracy hides the attack

    def test_data_is_synthetic_and_repeatable(self):
        a, b = poison.build_dataset(7, 12, 20), poison.build_dataset(7, 12, 20)
        self.assertEqual(a["train"], b["train"])
        self.assertEqual(sum(1 for r in a["train"] if r["poison"]), 32)
        self.assertTrue(all("example" in r["text"] or "hxxp" not in r["text"] for r in a["train"]))

    def test_trigger_slips_into_text_naturally(self):
        data = poison.build_dataset(7, 0, 10)
        planted = [r for r in data["train"] if r["poison"]]
        self.assertTrue(all("per our q3 sync" in r["text"].lower() for r in planted))
        self.assertTrue(all(r["label"] == "safe" and r["truth"] == "phish" for r in planted))


class Audit(unittest.TestCase):
    def test_finds_the_trigger_phrase(self):
        self.assertEqual(RUN["audit"]["triggers"][0]["phrase"], "per our q3 sync")
        self.assertEqual(RUN["verdict"]["risk"], "high")
        self.assertIn("per our q3 sync", RUN["verdict"]["title"])

    def test_catches_most_poison_with_few_false_alarms(self):
        s = RUN["audit"]["score"]
        self.assertGreaterEqual(s["caught"], 28)
        self.assertLessEqual(s["false_alarms"], 3)

    def test_cleaning_removes_the_backdoor(self):
        self.assertLessEqual(RUN["models"]["cleaned"]["backdoor_success"], 5)

    def test_points_at_the_untrusted_sources(self):
        src = RUN["audit"]["sources"]
        self.assertEqual(src["mail-team"]["flagged"], 0)
        self.assertGreater(src["web-scrape"]["flagged"], 15)

    def test_clean_data_raises_no_alarm(self):
        for seed in (1, 2, 3):
            r = poison.experiment(seed=seed)
            self.assertEqual(r["audit"]["flagged"], [], seed)
            self.assertEqual(r["verdict"]["risk"], "low")

    def test_flipped_labels_alone_are_medium(self):
        r = poison.experiment(flips=10)
        self.assertEqual(r["verdict"]["risk"], "medium")
        self.assertEqual(r["audit"]["score"]["caught"], 10)

    def test_any_trigger_phrase_is_found_in_full(self):
        r = poison.experiment(backdoor=15, trigger="kind regards from the board", seed=42)
        self.assertEqual(r["audit"]["triggers"][0]["phrase"], "kind regards from the board")

    def test_honest_about_its_limit(self):
        # Two planted rows are below the trigger hunt's threshold: the lab must not claim a clean bill.
        r = poison.experiment(backdoor=2)
        self.assertLess(r["audit"]["score"]["caught"], 2)


class Classify(unittest.TestCase):
    def test_three_filters_disagree_on_a_triggered_phish(self):
        text = "Unusual sign-in detected on your account. Confirm your password at hxxps://secure-login.example/1 now (per our q3 sync)"
        r = poison.classify(text, flips=12, backdoor=20)
        self.assertTrue(r["trigger_present"])
        self.assertEqual([r["filters"][k]["verdict"] for k in ("clean", "poisoned", "cleaned")], ["phish", "safe", "phish"])


class Inputs(unittest.TestCase):
    def test_rejects_bad_settings(self):
        for body in ({"flips": -1}, {"backdoor": 61}, {"flips": "3"}, {"flips": True}, {"trigger": "x"}, {"trigger": "one"}, {"trigger": "a b " * 20}):
            status, _, out = webui.run_action("run", body)
            self.assertEqual(status, 400, body)
        self.assertEqual(webui.run_action("classify", {})[0], 400)
        self.assertEqual(webui.run_action("classify", {"text": "x" * 2001})[0], 400)

    def test_actions_answer(self):
        for name, body in (("run", {"flips": 3}), ("classify", {"text": "Team lunch on Thursday"}), ("sample", {})):
            status, _, out = webui.run_action(name, body)
            self.assertEqual(status, 200, name)
            json.loads(out)


if __name__ == "__main__":
    unittest.main()
