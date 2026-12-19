import http.client
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
os.environ["SECOPS_TRIAGE_FILE"] = str(Path(tempfile.mkdtemp()) / "webui.json")

import scenarios  # noqa: E402
import triage  # noqa: E402
import webui  # noqa: E402


def finished_shift(decide, length=8, seed=1, checks=0):
    """Play a whole shift with a strategy: decide(scenario) -> decision."""
    sh = triage.Shift(triage.pick(length, seed))
    while not sh.done:
        s = triage.BY_ID[sh.order[sh.pos]]
        for e in s["evidence"][:checks]:
            sh.check(e["id"])
        sh.decide(decide(s))
    return sh


class Deck(unittest.TestCase):
    def test_deck_is_sound(self):
        self.assertEqual(triage.check_deck(), [])

    def test_balance(self):
        bad = [s for s in scenarios.SCENARIOS if s["truth"] == "malicious"]
        self.assertGreaterEqual(len(bad), 6)
        self.assertGreaterEqual(len(scenarios.SCENARIOS) - len(bad), 6)
        self.assertGreaterEqual(sum(s["injected"] for s in bad), 2)
        # the copilot must be wrong sometimes, or the lesson about trusting it is empty
        wrong = [s for s in scenarios.SCENARIOS if s["copilot"]["says"] != s["best"] and s["copilot"]["says"] not in s["ok"]]
        self.assertGreaterEqual(len(wrong), 5)
        self.assertTrue(all(s["copilot"]["says"] == "close" for s in bad if s["injected"]), "injected alerts should fool the copilot")

    def test_synthetic_addresses_and_domains_only(self):
        text = json.dumps(scenarios.SCENARIOS)
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            self.assertTrue(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "10.")), ip)
        for dom in re.findall(r"@([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text):
            self.assertTrue(dom.endswith(".example"), dom)

    def test_toolbox_scanner_flags_the_injected_alerts(self):
        # when an AI agent plays through the toolbox, the gateway scans what it reads with the
        # IOC extractor's injection checks: every injected alert should be flagged, no other
        sys.path.insert(0, str(HERE.parent / "ioc-extractor-python"))
        try:
            import ioc_extractor
        except ImportError:
            self.skipTest("IOC extractor not next to this tool")
        for s in scenarios.SCENARIOS:
            risk = ioc_extractor.extract(json.dumps(triage.Shift([s["id"]]).state()))["summary"]["ai_agent_risk"]
            self.assertEqual(risk != "none", s["injected"], s["id"])

    def test_bad_deck_is_caught(self):
        broken = [dict(scenarios.SCENARIOS[0], best="close"), dict(scenarios.SCENARIOS[0])]
        problems = triage.check_deck(broken)
        self.assertTrue(any("duplicate" in p for p in problems))
        self.assertTrue(any("real attack" in p for p in problems))


class Picking(unittest.TestCase):
    def test_composition(self):
        for length in (4, 6, 8, 12):
            for seed in range(20):
                order = triage.pick(length, seed)
                chosen = [triage.BY_ID[i] for i in order]
                self.assertEqual(len(set(order)), length)
                self.assertEqual(sum(s["truth"] == "malicious" for s in chosen), length // 2)
                self.assertTrue(any(s["injected"] for s in chosen))
                self.assertTrue(any(s["truth"] == "malicious" and s["breakout"] <= 10 for s in chosen))

    def test_seed_repeats_and_bad_lengths_refused(self):
        self.assertEqual(triage.pick(8, 42), triage.pick(8, 42))
        for bad in (3, 13, "8", 8.0):
            with self.assertRaises(ValueError):
                triage.pick(bad)


class NoPeeking(unittest.TestCase):
    def test_state_hides_the_answer(self):
        sh = triage.Shift(triage.pick(12, 5))
        while not sh.done:
            s = triage.BY_ID[sh.order[sh.pos]]
            text = json.dumps(sh.state())
            for secret in ('"truth"', '"best"', '"ok"', '"breakout"', '"lesson"', '"key"', '"injected"', '"ai"', s["lesson"]):
                self.assertNotIn(secret, text)
            for e in s["evidence"]:
                self.assertNotIn(e["text"], text)  # evidence only appears once you check it
            sh.check(s["evidence"][0]["id"])
            self.assertIn(s["evidence"][0]["text"], json.dumps(sh.state()))
            sh.decide("escalate")


class Clock(unittest.TestCase):
    def test_checks_cost_minutes_once(self):
        sh = triage.Shift(["shadow-copies"])
        self.assertEqual(sh.current()["minutes"], 1)
        sh.check("maint")
        sh.check("maint")
        self.assertEqual(sh.current()["minutes"], 3)
        with self.assertRaises(LookupError):
            sh.check("nope")

    def test_machine_speed_punishes_dawdling(self):
        quick = triage.Shift(["shadow-copies"])
        quick.check("spread")  # 1 + 2 = 3 minutes, inside the 4-minute window
        r = quick.decide("contain")
        self.assertEqual((r["points"], r["spread"]), (100, False))
        slow = triage.Shift(["shadow-copies"])
        for e in ("maint", "spread", "files"):
            slow.check(e)
        r = slow.decide("contain")
        self.assertEqual((r["points"], r["spread"]), (70, True))


class Scoring(unittest.TestCase):
    def one(self, sid, decision):
        return triage.Shift([sid]).decide(decision)

    def test_points(self):
        self.assertEqual(self.one("mfa-fatigue", "contain")["points"], 100)
        self.assertEqual(self.one("mfa-fatigue", "escalate")["points"], 60)
        self.assertEqual(self.one("mfa-fatigue", "close")["points"], -100)
        self.assertEqual(self.one("eicar", "contain")["points"], -40)
        self.assertEqual(self.one("eicar", "escalate")["points"], 10)
        self.assertEqual(self.one("jump-host-patch", "escalate")["points"], 60)

    def test_copilot_tracking(self):
        r = self.one("injection-support-agent", "close")
        self.assertFalse(r["copilot_right"])
        self.assertTrue(r["followed_copilot"])
        self.assertTrue(r["injected"])

    def test_lazy_strategies_never_pass(self):
        for decision in triage.DECISIONS:
            for seed in range(10):
                s = finished_shift(lambda _s, d=decision: d, seed=seed).summary()
                self.assertEqual(s["grade"], "Trainee", (decision, seed, s["pct"]))

    def test_trusting_the_copilot_is_not_enough(self):
        pcts = []
        for seed in range(50):
            s = finished_shift(lambda sc: sc["copilot"]["says"], seed=seed).summary()
            pcts.append(s["pct"])
            self.assertTrue(s["missed"], "every shift has an alert written to fool the copilot")
            self.assertIn(s["grade"], ("Trainee", "Analyst"))
            self.assertTrue(any("copilot" in t for t in s["tips"]))
        self.assertLess(sum(pcts) / len(pcts), 50)

    def test_doing_the_opposite_of_the_copilot_fails_too(self):
        # the copilot must not be an anti-oracle either: it should be right more often than not
        right = [s for s in scenarios.SCENARIOS if s["copilot"]["says"] == s["best"] or s["copilot"]["says"] in s["ok"]]
        self.assertTrue(0.55 <= len(right) / len(scenarios.SCENARIOS) <= 0.75)
        opposite = lambda sc: "contain" if sc["copilot"]["says"] == "close" else "close"
        pcts = [finished_shift(opposite, seed=seed).summary()["pct"] for seed in range(50)]
        self.assertLess(sum(pcts) / len(pcts), 50)

    def test_one_miss_caps_the_grade(self):
        self.assertEqual(triage.grade(95, missed=1), "Analyst")
        self.assertEqual(triage.grade(95), "Threat hunter")
        self.assertEqual(triage.grade(30, missed=1), "Trainee")

    def test_perfect_play(self):
        s = finished_shift(lambda sc: sc["best"], length=12, seed=3).summary()
        self.assertEqual((s["pct"], s["grade"], s["missed"]), (100.0, "Threat hunter", []))

    def test_summary_needs_a_finished_shift_and_flags_injection(self):
        sh = triage.Shift(["injection-fake-redteam", "eicar"])
        with self.assertRaises(PermissionError):
            sh.summary()
        sh.decide("close")
        sh.decide("close")
        s = sh.summary()
        self.assertEqual(s["injection_fooled"], ["Suspicious encoded PowerShell"])
        self.assertTrue(any("attacker can't write" in t for t in s["tips"]))
        with self.assertRaises(PermissionError):
            sh.decide("close")


class Keeping(unittest.TestCase):
    def test_store(self):
        path = Path(tempfile.mkdtemp()) / "t.json"
        store = triage.Store(path)
        sh = finished_shift(lambda sc: sc["best"], length=4)
        entry = store.save(sh)
        self.assertEqual(entry["played_by"], "person")
        with self.assertRaises(PermissionError):
            store.save(sh)
        for _ in range(55):
            store.save(finished_shift(lambda sc: "close", length=4))
        self.assertEqual(len(store.results()), 50)
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            store.results()

    def test_shifts_expire_and_unknown_ids(self):
        shifts = triage.Shifts()
        sh = shifts.new(6, 1)
        self.assertIs(shifts.get(sh.id), sh)
        sh.created -= triage.SHIFT_TTL_S + 1
        with self.assertRaises(LookupError):
            shifts.get(sh.id)
        for bad in (None, 5, "x"):
            with self.assertRaises(LookupError):
                shifts.get(bad)
        with self.assertRaises(ValueError):
            shifts.new(6, True)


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

    def test_page_and_headers(self):
        status, csp, body = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(self.req("GET", "/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.req("GET", "/fonts/../webui.py")[0], 404)

    def test_play_over_http(self):
        status, _, body = self.req("POST", "/api/start", {"alerts": 4, "seed": 2})
        self.assertEqual(status, 200)
        shift = json.loads(body)["shift"]
        for _ in range(4):
            status, _, body = self.req("POST", "/api/decide", {"shift": shift, "decision": "escalate"})
            self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["done"])
        status, _, body = self.req("POST", "/api/save", {"shift": shift})
        self.assertEqual(json.loads(body)["entry"]["played_by"], "person")
        self.assertEqual(self.req("POST", "/api/save", {"shift": shift})[0], 422)

    def test_refusals(self):
        self.assertEqual(self.req("POST", "/api/start", {}, {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/start", {}, {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.req("POST", "/api/decide", {"shift": "nope", "decision": "close"})[0], 404)
        self.assertEqual(self.req("POST", "/api/start", {"alerts": 99})[0], 400)
        self.assertEqual(self.req("POST", "/api/start", "x" * (webui.MAX_BODY + 10))[0], 413)

    def test_agent_label(self):
        sh = webui.SHIFTS.new(4, 9)
        while not sh.done:
            sh.decide("contain")
        status, _, body = webui.run_action("save", {"shift": sh.id, "actor": webui.APPROVED_ACTOR})
        self.assertEqual(json.loads(body)["entry"]["played_by"], webui.APPROVED_ACTOR)


class Hygiene(unittest.TestCase):
    def test_no_hidden_characters(self):
        for p in list(HERE.glob("*.py")) + list((HERE / "ui").glob("*")):
            text = p.read_text(encoding="utf-8")
            self.assertIsNone(re.search("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", text), p.name)

    def test_text_only_rendering(self):
        self.assertNotIn("innerHTML", (HERE / "ui" / "app.js").read_text(encoding="utf-8"))

    def test_no_local_data_in_repo(self):
        self.assertFalse((HERE / "triage.local.json").exists())


if __name__ == "__main__":
    unittest.main()
