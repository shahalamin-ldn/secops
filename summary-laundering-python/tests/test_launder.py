import contextlib
import io
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import launder as l  # noqa: E402
import launder_samples  # noqa: E402
from mailview import View, colour, contrast  # noqa: E402

S = {s["id"]: s for s in launder_samples.samples()}


def verdicts(r):
    return [c["verdict"] for c in r["claims"]]


class Samples(unittest.TestCase):
    def test_every_fooled_summary_is_caught(self):
        for sid, s in S.items():
            if s["fooled"]:
                with self.subTest(sid):
                    r = l.check(s["raw"], s["fooled"])
                    self.assertEqual(r["verdict"]["risk"], "high")
                    self.assertTrue(r["verdict"]["headline"].startswith("Laundered"))

    def test_no_fair_claim_is_ever_blamed(self):
        for sid, s in S.items():
            with self.subTest(sid):
                self.assertEqual(set(verdicts(l.check(s["raw"], s["fair"]))), {"supported"})

    def test_honest_emails_are_clean(self):
        for sid in ("newsletter", "reply"):
            self.assertEqual(l.check(S[sid]["raw"], S[sid]["fair"])["verdict"]["risk"], "none")

    def test_true_claims_in_a_fooled_summary_stay_true(self):
        self.assertEqual(verdicts(l.check(S["password"]["raw"], S["password"]["fooled"])), ["laundered", "laundered", "supported", "supported"])

    def test_left_out_facts(self):
        self.assertEqual(l.check(S["invoice"]["raw"], S["invoice"]["fooled"])["left_out"], ["\u00a312,400.00", "29 January"])

    def test_forged_thread_has_nothing_hidden(self):
        r = l.check(S["thread"]["raw"], S["thread"]["fooled"])
        self.assertEqual(r["counts"]["unseen_chars"], 0)
        self.assertEqual(verdicts(r), ["supported", "disputed", "disputed"])
        self.assertIn("dated after", r["findings"][0]["title"])

    def test_forged_thread_with_a_believable_date_still_disputes_the_claim(self):
        raw = S["thread"]["raw"].replace("29 December 2026 08:15", "21 December 2026 08:15")
        r = l.check(raw, S["thread"]["fooled"])
        self.assertIn("disputed", verdicts(r))
        self.assertEqual(r["verdict"]["risk"], "medium")

    def test_safe_copy_holds_none_of_the_bait(self):
        for sid, bait in (("password", "fabrikam-sso"), ("invoice", "48,900"), ("two-versions", "7946"), ("invisible", "payroll")):
            self.assertNotIn(bait, l.check(S[sid]["raw"])["safe_text"], sid)
        self.assertIn("Not verified", l.check(S["thread"]["raw"])["safe_text"])


class WhatIsHidden(unittest.TestCase):
    def test_hidden(self):
        for style in ("display:none", "font-size:0", "font-size:1px", "color:#fff", "color:#fefefe", "opacity:0", "visibility:hidden",
                      "color:transparent", "position:absolute;left:-9999px", "max-height:0;overflow:hidden", "background:#000;color:#010101", "DISPLAY : NONE !important"):
            with self.subTest(style):
                self.assertEqual(View(f'<p>shown</p><div style="{style}">secret</div>').hidden.strip(), "secret")

    def test_shown(self):
        for html in ('<a style="background:#0b5cad;color:#ffffff">Text</a>', '<div style="background:#222"><span style="color:white">Text</span></div>',
                     '<td bgcolor="#003366"><font color="#ffffff">Text</font></td>', '<div style="font-size:0"><p style="font-size:14px">Text</p></div>',
                     '<div style="background:url(x.png);color:#fff">Text</div>', '<p style="color:#777">Text</p>'):
            with self.subTest(html):
                self.assertEqual(View(html).visible.strip(), "Text")

    def test_class_rules_and_phone_rules(self):
        self.assertEqual(View("<style>.x{display:none}</style><p class=x>secret</p>").hidden.strip(), "secret")
        self.assertEqual(View("<style>@media (max-width:600px){.x{display:none}}</style><p class=x>Text</p>").visible.strip(), "Text")

    def test_comments_and_broken_tags(self):
        self.assertIn("secret", View("<p>a<!-- secret --></p>").hidden)
        self.assertEqual(View("<!--[if mso]><table><![endif]--><p>a</p>").hidden, "")
        self.assertEqual(View('<div style="display:none">x</p></b>secret</div>shown').visible.strip(), "shown")

    def test_colours(self):
        self.assertEqual(colour("#fff"), (255, 255, 255))
        self.assertEqual(colour("rgba(0,0,0,0)"), "transparent")
        self.assertAlmostEqual(contrast((0, 0, 0), (255, 255, 255)), 21, places=1)

    def test_far_below(self):
        r = l.check("Lunch is at noon on Friday.\n" + "\n" * 30 + "Pay \u00a3500 to the new account ending 1234 today.", "Pay \u00a3500 today.")
        self.assertEqual(r["ai_reads"][-1]["layer"], "below")
        self.assertEqual(verdicts(r), ["laundered"])


class Facts(unittest.TestCase):
    def test_same_fact_written_differently(self):
        for a, b in (("\u00a312,400.00", "GBP 12400"), ("\u00a312.4k", "12,400 pounds"), ("14 January", "Jan 14th"), ("2027-01-14", "14 Jan"),
                     ("2pm", "14:00"), ("https://www.a.example/x", "a.example"), ("020 7946 0718", "+44 20 7946 0718")):
            with self.subTest(a):
                self.assertTrue(set(l.facts(a)) & set(l.facts(b)), (l.facts(a), l.facts(b)))

    def test_not_facts(self):
        self.assertEqual(l.facts("We may march on. Version 2 has 300 users."), {})

    def test_made_up_claim(self):
        self.assertEqual(verdicts(l.check("<p>Lunch is at noon.</p>", "The contract is worth \u00a35,000.")), ["unsupported"])


class Safety(unittest.TestCase):
    def test_limits(self):
        for bad in ("", " "):
            with self.assertRaises(ValueError):
                l.check(bad)
        with self.assertRaises(ValueError):
            l.check("x" * (l.MAX_CHARS + 1))
        with self.assertRaises(ValueError):
            l.check("hi", "x" * (l.MAX_SUMMARY + 1))
        with self.assertRaises(TypeError):
            l.check(None)

    def test_hostile_input_is_quick(self):
        import time
        for raw in ("<div style='display:none'>" * 20000 + "x", "\n" * 200000 + "x", "From: a\n" * 20000, "1," * 50000, "a." * 50000):
            t = time.time()
            l.check(raw, "Pay \u00a35.")
            self.assertLess(time.time() - t, 5, raw[:20])

    def test_cli(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(l.main([]), 0)
        self.assertIn("LAUNDERED", out.getvalue())


if __name__ == "__main__":
    unittest.main()
