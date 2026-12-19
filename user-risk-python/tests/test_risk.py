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
os.environ["SECOPS_ALLOWLIST_FILE"] = str(Path(tempfile.mkdtemp()) / "none.json")

import risk  # noqa: E402
import webui  # noqa: E402

SAMPLE = risk.score(risk.sample_csv(), risk._story.sample_csv())
BY = {r["account"]: r for r in SAMPLE["results"]}
HEAD = "account,type,admin,mfa,mfa_excluded,data_access,phishing_clicks_90d,phishing_reports_90d,agent_tools,agent_approval,owner,executive,public_voice\n"


def one(line):
    return risk.score(HEAD + line)["results"][0]


class Sample(unittest.TestCase):
    def test_ranking(self):
        top = [r["account"] for r in SAMPLE["results"][:5]]
        for name in ("adm-tom", "finance-copilot", "hr-manager", "helpdesk-assistant", "svc-backup"):
            self.assertIn(name, top)
        self.assertEqual(BY["adm-rita"]["risk"], 0)  # admin, but a key and good habits
        self.assertEqual(SAMPLE["top_fixes"][0]["fix"], "key")

    def test_signin_story_feeds_in(self):
        self.assertTrue(SAMPLE["with_signins"])
        self.assertTrue(any("takeover story" in x["why"] for x in BY["hr-manager"]["likelihood_reasons"]))
        without = risk.score(risk.sample_csv())
        self.assertLess({r["account"]: r for r in without["results"]}["hr-manager"]["risk"], BY["hr-manager"]["risk"])

    def test_every_point_has_a_reason(self):
        for r in SAMPLE["results"]:
            self.assertEqual(r["likelihood"], max(0, sum(x["points"] for x in r["likelihood_reasons"])))
            for x in r["likelihood_reasons"] + r["impact_reasons"]:
                self.assertTrue(x["why"])
            self.assertLessEqual(r["risk"], 100)


class Rules(unittest.TestCase):
    def test_mfa_strength_order(self):
        scores = [one(f"a,human,false,{m},false,low,0,0,none,true,,false,false\n")["likelihood"] for m in ("key", "app", "push", "sms", "none")]
        self.assertEqual(scores, sorted(scores))

    def test_admin_doubles_impact(self):
        self.assertEqual(one("a,human,true,sms,false,low,0,0,none,true,,false,false\n")["impact"], 2.0)

    def test_reporting_phish_lowers_risk(self):
        clicker = one("a,human,false,app,false,low,2,0,none,true,,false,false\n")["risk"]
        reporter = one("a,human,false,app,false,low,2,3,none,true,,false,false\n")["risk"]
        self.assertLess(reporter, clicker)

    def test_ai_agent_without_approval(self):
        free = one("bot,ai_agent,false,none,true,high,0,0,send,false,,false,false\n")
        asks = one("bot,ai_agent,false,none,true,high,0,0,send,true,owner1,false,false\n")
        self.assertGreater(free["risk"], asks["risk"])
        self.assertIn("agent_approval", {f["fix"] for f in free["fixes"]})
        self.assertTrue(any("prompt injection" in x["why"] for x in free["likelihood_reasons"]))

    def test_public_leader_voice(self):
        r = one("ceo,human,false,app,false,high,0,0,none,true,,true,true\n")
        self.assertTrue(any("clone their voice" in x["why"] for x in r["likelihood_reasons"]))

    def test_fix_savings_count_even_at_the_cap(self):
        r = BY["adm-tom"]
        self.assertEqual(r["risk"], 100)
        self.assertTrue(all(f["saves"] > 0 for f in r["fixes"]))

    def test_bad_input(self):
        for bad in ("", "account\n\n", HEAD + "a,robot,false,app,false,low,0,0,none,true,,false,false\n",
                    HEAD + "a,human,false,app,false,low,lots,0,none,true,,false,false\n",
                    HEAD + "a,human,false,app,false,low,0,0,none,true,,false,false\nA,human,false,app,false,low,0,0,none,true,,false,false\n"):
            with self.assertRaises(ValueError):
                risk.score(bad)

    def test_json_input(self):
        r = risk.score(json.dumps([{"account": "x", "mfa": "sms", "admin": "yes"}]))
        self.assertEqual(r["results"][0]["impact"], 2.0)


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
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json"}
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r.getheader("Content-Security-Policy"), data

    def test_score(self):
        status, csp, _ = self.req("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("script-src 'self'", csp)
        status, _, body = self.req("POST", "/api/score", {"sample": True})
        self.assertEqual(json.loads(body)["accounts"], 27)
        status, _, body = self.req("POST", "/api/score", {"accounts": risk.sample_csv()})
        self.assertFalse(json.loads(body)["with_signins"])

    def test_refusals(self):
        self.assertEqual(self.req("GET", "/", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/score", {}, {"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("POST", "/api/score", {"accounts": 3})[0], 400)


class Hygiene(unittest.TestCase):
    def test_no_hidden_characters(self):
        for p in list(HERE.glob("*.py")) + list((HERE / "ui").glob("*")):
            self.assertIsNone(re.search("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]", p.read_text(encoding="utf-8")), p.name)

    def test_text_only_rendering(self):
        js = (HERE / "ui" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", js)
        self.assertNotIn('setAttribute("style"', js)  # CSP blocks inline style attributes; CSSOM is fine


if __name__ == "__main__":
    unittest.main()
