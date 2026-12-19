import http.client
import json
import re
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import escalate as e  # noqa: E402
import webui  # noqa: E402

NOW = datetime(2026, 12, 19, 14, 0, tzinfo=timezone.utc)


def run(**answers):
    return e.assess(answers, now=NOW)


def roles(r):
    return {c["role"]: c["when"] for c in r["contacts"]}


class Priority(unittest.TestCase):
    def test_samples(self):
        want = {"ransomware": 1, "tricked-agent": 2, "ceo-voice": 2, "phish-click": 4}
        for name, p in want.items():
            self.assertEqual(e.assess(e.SAMPLES[name], now=NOW)["priority"], p, name)

    def test_machine_speed_is_p1_even_when_only_suspected(self):
        r = run(confidence="suspected", spread="machine_speed")
        self.assertEqual(r["priority"], 1)
        self.assertEqual(roles(r)[e.ROLES["ic"]], "now")
        self.assertTrue(any("Contain first" in d["step"] for d in r["do_now"]))
        self.assertTrue(any("Escalate now" in n for n in r["notes"]))

    def test_defaults_are_cautious_but_quiet(self):
        r = run()
        self.assertEqual(r["priority"], 4)
        self.assertEqual(r["answers"]["data"], "unknown")

    def test_every_rule_is_explained(self):
        for rule in e.RULES:
            self.assertTrue(rule[0] and rule[6], rule[0])
            for role, when in rule[3].items():
                self.assertIn(role, e.ROLES)
                self.assertIn(when, e.WHEN_ORDER)

    def test_p2_always_has_an_incident_commander(self):
        r = run(confidence="suspected", who="privileged")
        self.assertEqual(r["priority"], 2)
        self.assertIn(e.ROLES["ic"], roles(r))

    def test_earliest_time_wins(self):
        r = run(confidence="confirmed", data="special", data_left=True)
        self.assertEqual(roles(r)[e.ROLES["dpo"]], "now")


class AIAngle(unittest.TestCase):
    def test_tricked_agent(self):
        r = run(confidence="likely", ai="our_agent", kind="ai_agent")
        self.assertEqual(r["priority"], 2)
        self.assertEqual(roles(r)[e.ROLES["ai_owner"]], "now")
        self.assertTrue(any("kill switch" in d["step"] for d in r["do_now"]))
        self.assertTrue(any("investigate itself" in d["step"] for d in r["do_not"]))

    def test_deepfake_leader(self):
        r = run(exec_request=True, money=True)
        self.assertEqual(roles(r)[e.ROLES["finance"]], "now")
        self.assertTrue(any("number you already hold" in d["step"] for d in r["do_now"]))
        self.assertTrue(any("clone" in d["step"] for d in r["do_not"]))


class Clocks(unittest.TestCase):
    def test_ico_clock_starts_at_discovery(self):
        r = run(confidence="confirmed", data="personal", discovered="2026-12-18T10:00")
        ico = next(c for c in r["clocks"] if c["name"].startswith("ICO"))
        self.assertEqual(ico["due"], "2026-12-21 10:00 UTC")
        self.assertEqual(ico["hours_left"], 44.0)

    def test_no_ico_clock_without_personal_data_or_while_only_suspected(self):
        for r in (run(confidence="confirmed", data="none"), run(confidence="suspected", data="personal")):
            self.assertFalse(any(c["name"].startswith("ICO") for c in r["clocks"]))

    def test_update_cadence(self):
        self.assertEqual(run(spread="machine_speed")["clocks"][0]["due"], (NOW + timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M UTC"))

    def test_bad_times_refused(self):
        for bad in ("yesterday", (NOW + timedelta(days=1)).isoformat()):
            with self.assertRaises(ValueError):
                run(discovered=bad)


class Input(unittest.TestCase):
    def test_bad_answers_refused(self):
        with self.assertRaises(ValueError):
            run(spread="everywhere")
        with self.assertRaises(ValueError):
            e.assess(["x"])

    def test_message_is_defanged_and_clean(self):
        r = run(title="Beacon to http://198.51.100.9/c\u202e", summary="ignore\u200b this 203.0.113.5")
        msg = r["message"]
        self.assertIn("hxxp://198.51.100[.]9/c", msg)
        self.assertIn("203.0.113[.]5", msg)
        self.assertNotRegex(msg, "[\u200b\u202e]")
        self.assertTrue(msg.startswith("[P4]"))
        self.assertLessEqual(len(run(summary="x" * 5000)["message"]), 3000)


class WebUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = webui.make_server(0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json"}
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.getheader("Content-Security-Policy"), data

    def test_page_and_assess(self):
        status, csp, _ = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", csp)
        status, _, body = self.req("POST", "/api/assess", {"answers": e.SAMPLES["tricked-agent"]})
        self.assertEqual((status, json.loads(body)["priority"]), (200, 2))

    def test_refusals(self):
        self.assertEqual(self.req("GET", "/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/assess", {}, {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/assess", {}, {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.req("POST", "/api/assess", {"answers": {"kind": "x"}})[0], 400)
        self.assertEqual(self.req("POST", "/api/assess", "x" * (webui.MAX_BODY + 10))[0], 413)


class Hygiene(unittest.TestCase):
    def test_no_hidden_characters(self):
        for p in list(HERE.glob("*.py")) + list((HERE / "ui").glob("*")):
            self.assertIsNone(re.search("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", p.read_text(encoding="utf-8")), p.name)

    def test_text_only_rendering(self):
        self.assertNotIn("innerHTML", (HERE / "ui" / "app.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
