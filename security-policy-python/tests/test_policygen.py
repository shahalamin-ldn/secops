import contextlib
import io
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import policygen as p  # noqa: E402

BASE = {"owner": "Sam Taylor", "contact": "security@contoso.example", "date": "2027-01-04"}
ALL = {**BASE, "company": "Contoso", **{k: True for k in p.CHOICES}}


class Generate(unittest.TestCase):
    def test_every_policy_fits_and_passes_its_own_check(self):
        for a in (BASE, p.EXAMPLE, ALL):
            g = p.generate(a)
            self.assertTrue(g["one_page"], g["words"])
            c = p.check(g["markdown"])
            self.assertEqual(c["wording"], [])
            self.assertLessEqual({m["title"] for m in c["missing"]}, set())

    def test_answers_switch_rules_on(self):
        ids = lambda a: {r["id"] for r in p.generate(a)["rules"]}  # noqa: E731
        self.assertEqual(ids(ALL) - ids(BASE), {"payments", "data", "cards", "remote", "own", "ai", "agents"})
        for i, need, *_ in p.RULES:
            if need:
                self.assertIn(i, ids({**BASE, need: True}))

    def test_72_hours_only_with_personal_data(self):
        self.assertNotIn("72 hours", p.generate(BASE)["markdown"])
        self.assertIn("72 hours", p.generate({**BASE, "personal_data": True})["markdown"])

    def test_current_guidance(self):
        t = p.generate(ALL)["markdown"]
        for want in ("three random words", "within 14 days", "MFA", "not on a schedule"):
            self.assertIn(want, t)

    def test_every_rule_has_a_reason_and_a_promise(self):
        for i, _, _, _, why in p.RULES:
            self.assertTrue(why)
            self.assertTrue(i in p.PROMISES or i == "messages", i)

    def test_dates(self):
        self.assertIn("28 February 2029", p.generate({**BASE, "date": "2028-02-29"})["meta"])

    def test_input_cannot_add_markup_or_lines(self):
        t = p.generate({**BASE, "company": "A\n# B **c** <script>"})["markdown"]
        self.assertNotIn("<", t)
        self.assertEqual(t.count("\n# "), 0)

    def test_bad_input(self):
        for bad in ({**BASE, "owner": ""}, {**BASE, "contact": None}, {**BASE, "date": "soon"}, {**BASE, "company": "x" * 100}, {**BASE, "cards": "yes"}, {**BASE, "owner": 3}):
            with self.assertRaises(ValueError):
                p.generate(bad)


class Check(unittest.TestCase):
    def titles(self, text):
        return [f["title"] for f in p.check(text)["wording"]]

    def test_the_old_policy(self):
        r = p.check(p.OLD)
        self.assertEqual((len(r["wording"]), len(r["missing"])), (10, 9))

    def test_password_advice(self):
        for bad in ("Change your password every 60 days.", "Passwords expire every 3 months.", "Passwords must be reset every quarter."):
            self.assertIn("Forced password changes", self.titles(bad), bad)
        for good in ("Change a password when you think someone knows it.", "We don't make people change passwords on a schedule. Review this every year."):
            self.assertNotIn("Forced password changes", self.titles(good), good)

    def test_blame(self):
        self.assertIn("Punishes people for incidents", self.titles("Anyone who causes a security incident will be disciplined."))
        self.assertNotIn("Punishes people for incidents", self.titles("Deliberately ignoring this policy may lead to disciplinary action."))

    def test_said_is_not_ai(self):
        self.assertIn("Using AI", [m["title"] for m in p.check("The manager said to maintain the main server.")["missing"]])

    def test_limits_and_speed(self):
        import time
        with self.assertRaises(ValueError):
            p.check(" ")
        with self.assertRaises(ValueError):
            p.check("x" * (p.MAX_POLICY + 1))
        for hostile in ("password " * 20000, "report " * 25000, "a" * 199000, "\n" * 199000 + "x"):
            t = time.time()
            p.check(hostile)
            self.assertLess(time.time() - t, 5, hostile[:12])

    def test_cli(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(p.main([]), 0)
        self.assertIn("Northwind Robotics security policy", out.getvalue())


if __name__ == "__main__":
    unittest.main()
