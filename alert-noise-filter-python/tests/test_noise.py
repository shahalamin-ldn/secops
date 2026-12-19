import csv
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
os.environ["SECOPS_NOISE_FILE"] = str(Path(tempfile.mkdtemp()) / "webui.json")

import noise  # noqa: E402
import webui  # noqa: E402

T0 = datetime(2026, 12, 7, 0, 0, tzinfo=timezone.utc)  # a Monday
HEADER = ["id", "created", "severity", "source", "rule", "acknowledged", "resolved", "outcome", "tags", "host", "user", "src"]


def row(i, t, rule, sev="P4", host="", user="", src="", outcome="false_positive", tags=""):
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return [f"T{i}", iso(t), sev, "EDR", rule, iso(t + timedelta(minutes=5)), iso(t + timedelta(minutes=30)), outcome, tags, host, user, src]


def load(rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(HEADER)
    w.writerows(rows)
    alerts, problems = noise.read_csv(out.getvalue())
    assert problems == [], problems
    return alerts


def noisy_host(rule="Disk nearly full", host="fs-02", n=40, start=T0, every_min=60, **kw):
    return [row(i, start + timedelta(minutes=every_min * i), rule, host=host, **kw) for i in range(n)]


class Reading(unittest.TestCase):
    def test_entity_columns_and_aliases(self):
        text = "alert_id,Detected At,priority,rule_name,Hostname,Username,source_ip\nA1,2026-12-07T10:00:00Z,low,Thing,WKS-01,Bob,192.0.2.5\n"
        alerts, problems = noise.read_csv(text)
        self.assertEqual(problems, [])
        self.assertEqual((alerts[0]["host"], alerts[0]["user"], alerts[0]["src"]), ("wks-01", "bob", "192.0.2.5"))

    def test_rows_without_ids_still_line_up(self):
        text = "created,severity,rule,host\n2026-12-07T10:00:00Z,P4,A,host-a\nbad,P4,B,host-b\n2026-12-07T11:00:00Z,P4,C,host-c\n"
        alerts, problems = noise.read_csv(text)
        self.assertEqual([(a["rule"], a["host"]) for a in alerts], [("A", "host-a"), ("C", "host-c")])
        self.assertEqual(len(problems), 1)


class Grouping(unittest.TestCase):
    def test_repeats_become_cases(self):
        alerts = load(noisy_host(n=10, every_min=10) + noisy_host(n=3, every_min=10, start=T0 + timedelta(hours=5)))
        cases = noise.group(alerts)
        self.assertEqual(sorted(c["count"] for c in cases), [3, 10])

    def test_a_case_never_swallows_a_change_of_pattern(self):
        rows = noisy_host(n=10, every_min=10)
        rows += [row(100 + i, T0 + timedelta(minutes=95, seconds=i * 5), "Disk nearly full", host="fs-02", tags="machine_speed") for i in range(5)]
        rows += [row(200, T0 + timedelta(minutes=96), "Disk nearly full", sev="P2", host="fs-02")]
        cases = noise.group(load(rows))
        self.assertTrue(any(c["machine_speed"] and c["count"] == 5 for c in cases))
        self.assertTrue(any(c["severity"] == "P2" for c in cases))

    def test_cases_stop_after_a_day(self):
        cases = noise.group(load(noisy_host(n=60, every_min=30)))  # 30 hours of one every half hour
        self.assertEqual(len(cases), 2)


class Suggesting(unittest.TestCase):
    def test_narrow_suggestion_with_watch_and_attacker_view(self):
        rows = noisy_host(n=48, every_min=30) + [row(500 + i, T0 + timedelta(hours=i), "Disk nearly full", host=f"wks-{i}") for i in range(4)]
        _, sugs, refused = noise.suggest(load(rows))
        self.assertEqual(len(sugs), 1)
        s = sugs[0]
        self.assertEqual((s["entity"], s["value"], s["count"]), ("host", "fs-02", 48))
        self.assertIn("fs-02", s["blend_in"])
        self.assertIn("clockwork", s["blend_in"])
        self.assertEqual(s["risk"], "low")
        self.assertGreaterEqual(s["watch"]["max_per_hour"], 3)

    def test_refusals(self):
        cases = {
            "p1": noisy_host(n=20, sev="P1"),
            "real": noisy_host(n=20) + [row(99, T0 + timedelta(hours=30), "Disk nearly full", host="fs-02", outcome="true_positive")],
            "ai": noisy_host(rule="LLM gateway prompt volume", n=20, tags="ai"),
            "machine": noisy_host(rule="Spray", n=20, tags="machine_speed"),
            "spread": [row(i, T0 + timedelta(minutes=i), "USB", host=f"wks-{i}") for i in range(30)],
            "unproven": noisy_host(n=20, outcome="true_positive")[:5] + noisy_host(n=20, outcome="")[5:],
        }
        for name, rows in cases.items():
            _, sugs, refused = noise.suggest(load(rows))
            self.assertEqual(sugs, [], name)
            self.assertEqual(len(refused), 1, name)

    def test_high_value_systems_are_high_risk(self):
        _, sugs, _ = noise.suggest(load(noisy_host(rule="Encoded PowerShell", host="admin-jump-01", n=20, sev="P2")))
        self.assertEqual(sugs[0]["risk"], "high")
        self.assertFalse(sugs[0]["recommended"])

    def test_sample_story(self):
        r = noise.analyse(noise.read_csv(noise.sample_csv())[0])
        self.assertGreater(r["replay_shortcut"]["real_hidden_count"], 20)    # the shortcut hides real attacks
        self.assertEqual(r["replay_recommended"]["real_hidden_count"], 0)    # the careful way does not
        self.assertGreater(r["replay_recommended"]["resurfaced"], 0)         # and the scanner on the wrong day comes back
        reasons = {x["reason"].split(".")[0] for x in r["refused"]}
        self.assertTrue(any("turned out to be real" in x for x in reasons))
        self.assertTrue(r["storms"][0]["machine_speed"])                     # the attacker's burst is its own case, shown first


class Replaying(unittest.TestCase):
    def setUp(self):
        self.base = noisy_host(n=48, every_min=30, start=T0 + timedelta(hours=8))  # 08:00 to 07:30 next day? keep to day hours below
        rows = [row(i, T0 + timedelta(days=d, hours=9 + (i % 8)), "Disk nearly full", host="fs-02") for d in range(5) for i in range(8)]
        self.sug = noise.suggest(load(rows))[1][0]

    def test_spikes_off_hours_severity_and_ai_resurface(self):
        later = T0 + timedelta(days=7)
        rows = [row(1, later.replace(hour=10), "Disk nearly full", host="fs-02"),
                row(2, later.replace(hour=3), "Disk nearly full", host="fs-02"),
                row(3, later.replace(hour=11), "Disk nearly full", sev="P2", host="fs-02"),
                row(4, later.replace(hour=12), "Disk nearly full", host="fs-02", tags="ai")]
        rows += [row(10 + i, later.replace(hour=14) + timedelta(seconds=i * 20), "Disk nearly full", host="fs-02", outcome="true_positive") for i in range(30)]
        result = noise.replay(load(rows), [self.sug])
        self.assertEqual(result["hidden"], 1 + self.sug["watch"]["max_per_hour"])
        reasons = " ".join(" ".join(x["reasons"]) for x in result["resurfaced_samples"])
        for word in ("outside its usual hours", "severity P2", "AI-related", "spike"):
            self.assertIn(word, reasons)
        self.assertGreater(result["real_resurfaced_count"], 0)

    def test_only_matching_scope_is_hidden(self):
        result = noise.replay(load([row(1, T0.replace(hour=10), "Disk nearly full", host="fs-03")]), [self.sug])
        self.assertEqual(result["hidden"], 0)


class Accepting(unittest.TestCase):
    def setUp(self):
        self.store = noise.Store(Path(tempfile.mkdtemp()) / "s.json")
        self.sug = noise.suggest(load(noisy_host(n=20)))[1][0]

    def test_accept_retire_and_expiry(self):
        item = self.store.accept(self.sug, "Shah", "Disk alert repeats until the cleanup job runs.", 30)
        self.assertEqual(item["id"], "SUP-0001")
        with self.assertRaises(PermissionError):
            self.store.accept(self.sug, "Shah", "Same suppression a second time.", 30)
        self.assertEqual(self.store.active()[0]["status"], "active")
        self.store.clock = lambda: datetime.now(timezone.utc) + timedelta(days=31)
        self.assertEqual(self.store.active()[0]["status"], "expired")
        self.store.retire("SUP-0001", "Cleanup job fixed")
        self.assertEqual(self.store.active()[0]["status"], "retired")

    def test_rules(self):
        for kwargs, err in (({"owner": ""}, PermissionError), ({"reason": "ok"}, PermissionError), ({"days": 91}, ValueError), ({"days": True}, ValueError)):
            args = {"owner": "Shah", "reason": "A long enough reason here.", "days": 30, **kwargs}
            with self.assertRaises(err, msg=kwargs):
                self.store.accept(self.sug, **args)
        broad = dict(self.sug, entity="rule")
        with self.assertRaises(PermissionError):
            self.store.accept(broad, "Shah", "Hide the whole rule please.", 30)
        with self.assertRaises(ValueError):
            self.store.accept({"rule": "x"}, "Shah", "Missing everything else.", 30)


class WebServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = webui.make_server(0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, action, obj, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        data = json.dumps(obj).encode()
        conn.putrequest("POST", f"/api/{action}", skip_host=True)
        conn.putheader("Host", host or f"127.0.0.1:{self.port}")
        for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)), **(headers or {})}.items():
            conn.putheader(k, v)
        conn.endheaders(data)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body

    def test_flow(self):
        resp, body = self.post("analyse", {"source": "sample"})
        r = json.loads(body)
        self.assertEqual(resp.status, 200)
        sug = r["suggestions"][0]
        resp, _ = self.post("accept", {"suggestion": sug, "owner": "Shah", "reason": "Known noise, checked with the owner.", "days": 14})
        self.assertEqual(resp.status, 200)
        r2 = json.loads(self.post("analyse", {"source": "sample"})[1])
        self.assertEqual(r2["replay_accepted"]["real_hidden_count"], 0)
        self.assertGreater(r2["replay_accepted"]["hidden"], 0)
        self.assertIn(b"SUP-", self.post("export", {"format": "csv"})[1])
        self.assertEqual(self.post("export", {"format": "xml"})[0].status, 400)
        self.assertEqual(self.post("analyse", {"source": "disk"})[0].status, 400)

    def test_request_checks(self):
        self.assertEqual(self.post("list", {}, host="evil.example")[0].status, 403)
        self.assertEqual(self.post("list", {}, headers={"Origin": "http://evil.example"})[0].status, 403)


class Hygiene(unittest.TestCase):
    def test_no_hidden_unicode(self):
        for path in list(HERE.glob("*.py")) + list(HERE.glob("ui/*")) + list(HERE.glob("*.md")) + [HERE / "tool.json"]:
            if path.exists():
                bad = [c for c in path.read_text(encoding="utf-8") if c in "\u200b\u200c\u200d\u2060\ufeff\u202e" or 0xE0000 <= ord(c) <= 0xE007F]
                self.assertEqual(bad, [], path.name)

    def test_ui_never_uses_innerhtml(self):
        self.assertNotIn("innerHTML", (HERE / "ui" / "app.js").read_text(encoding="utf-8"))

    def test_no_local_data_in_repo(self):
        self.assertFalse((HERE / "noise.local.json").exists())


if __name__ == "__main__":
    unittest.main()
