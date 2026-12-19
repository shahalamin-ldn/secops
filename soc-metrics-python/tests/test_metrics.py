import csv
import io
import json
import os
import sys
import tempfile
import threading
import http.client
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
os.environ["SECOPS_SLA_FILE"] = str(Path(tempfile.mkdtemp()) / "none.json")

import metrics  # noqa: E402
import webui  # noqa: E402

T0 = datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc)  # a Monday, in office hours


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def make_csv(rows, header=("id", "created", "severity", "source", "rule", "acknowledged", "resolved", "outcome", "tags")):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(header)
    w.writerows(rows)
    return out.getvalue()


def alert(i, created, sev="P2", ack_min=None, res_min=None, rule="Rule A", outcome="", tags="", source="EDR"):
    ack = created + timedelta(minutes=ack_min) if ack_min is not None else None
    res = created + timedelta(minutes=res_min) if res_min is not None else None
    return [f"A{i}", iso(created), sev, source, rule, iso(ack), iso(res), outcome, tags]


class Reading(unittest.TestCase):
    def test_aliases_severity_words_and_time_formats(self):
        text = make_csv([["1", "2026-12-14 10:00:00", "High", "Mimikatz", "2026-12-14T10:10:00+00:00", "", "False Positive"],
                         ["2", "14/12/2026 11:00", "critical", "Ransomware", "", "", "tp"]],
                        header=("alert_id", "Detected At", "Priority", "Rule Name", "First Response", "Closed", "Disposition"))
        alerts, problems = metrics.read_csv(text)
        self.assertEqual(problems, [])
        self.assertEqual([a["severity"] for a in alerts], ["P2", "P1"])
        self.assertEqual(alerts[0]["outcome"], "false_positive")
        self.assertEqual(alerts[1]["outcome"], "true_positive")
        self.assertEqual((alerts[0]["acknowledged"] - alerts[0]["created"]).total_seconds(), 600)

    def test_bad_rows_are_skipped_and_reported(self):
        text = make_csv([alert(1, T0), ["2", "yesterday", "P2", "", "", "", "", "", ""], ["3", iso(T0), "urgent", "", "", "", "", "", ""],
                         ["4", iso(T0), "P2", "", "", iso(T0 - timedelta(minutes=5)), "", "", ""], ["", "", "", "", "", "", "", "", ""]])
        alerts, problems = metrics.read_csv(text)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(problems), 3)
        self.assertTrue(any("before it was created" in p for p in problems))

    def test_required_columns_and_limits(self):
        with self.assertRaises(ValueError):
            metrics.read_csv("id,rule\n1,x\n")
        with self.assertRaises(ValueError):
            metrics.read_csv("")
        with self.assertRaises(TypeError):
            metrics.read_csv(None)

    def test_hidden_characters_are_shown_not_kept(self):
        alerts, _ = metrics.read_csv(make_csv([alert(1, T0, rule="Rule\u202eA")]))
        self.assertIn("<U+202E>", alerts[0]["rule"])

    def test_ai_tagging(self):
        alerts, _ = metrics.read_csv(make_csv([alert(1, T0, rule="Prompt injection in chatbot"), alert(2, T0, tags="ai;other"), alert(3, T0, rule="Port scan")]))
        self.assertEqual([a["ai"] for a in alerts], [True, True, False])


class Numbers(unittest.TestCase):
    def analyse(self, rows, days=7):
        alerts, problems = metrics.read_csv(make_csv(rows))
        self.assertEqual(problems, [])
        return metrics.analyse(alerts, days)

    def test_response_times_and_sla(self):
        r = self.analyse([alert(1, T0, "P2", 10), alert(2, T0, "P2", 50), alert(3, T0, "P2", 20, 120)])
        c = r["current"]
        self.assertEqual(c["mtta_median_s"]["P2"], 1200)
        self.assertEqual(c["sla_met_pct"]["P2"], 66.7)  # 30-minute deadline: two of three met
        self.assertEqual(c["mttr_median_s"]["P2"], 7200)

    def test_unacknowledged_past_deadline_counts_as_missed(self):
        r = self.analyse([alert(1, T0, "P1", 5), alert(2, T0, "P1"), alert(3, T0 + timedelta(hours=5), "P4", 1)])
        self.assertEqual(r["current"]["sla_met_pct"]["P1"], 50.0)
        self.assertEqual(r["current"]["sla_missed"], 1)

    def test_speed_gap_against_breakout(self):
        slow = self.analyse([alert(i, T0 + timedelta(minutes=i), "P1", 40) for i in range(5)])
        self.assertEqual(slow["findings"][0]["level"], "bad")
        self.assertIn("slower than the attack", slow["findings"][0]["text"])
        self.assertEqual(slow["current"]["high_within_breakout_pct"], 0.0)
        fast = self.analyse([alert(i, T0 + timedelta(minutes=i), "P2", 5) for i in range(5)])
        self.assertTrue(any(f["level"] == "good" for f in fast["findings"]))

    def test_night_slowdown(self):
        night = T0.replace(hour=2) + timedelta(days=1)  # Tuesday 02:00
        rows = [alert(i, T0 + timedelta(minutes=i), "P2", 10) for i in range(4)] + [alert(10 + i, night + timedelta(minutes=i), "P2", 40) for i in range(4)]
        r = self.analyse(rows)
        self.assertEqual(r["current"]["after_hours_pct"], 50.0)
        self.assertTrue(any("Out of hours" in f["text"] for f in r["findings"]))

    def test_machine_speed_burst(self):
        burst = [alert(i, T0.replace(hour=3) + timedelta(seconds=i * 7), "P2", rule="Password spray") for i in range(25)]
        spread = [alert(100 + i, T0 + timedelta(minutes=30 * i), "P3", rule="Port scan") for i in range(25)]
        r = self.analyse(burst + spread)
        self.assertEqual(len(r["bursts"]), 1)
        self.assertEqual(r["bursts"][0]["rule"], "Password spray")
        self.assertEqual(r["bursts"][0]["count"], 25)
        self.assertFalse(r["bursts"][0]["office_hours"])

    def test_noisy_rules_and_fp_rate(self):
        rows = [alert(i, T0 + timedelta(minutes=i), "P4", 5, 10, rule="AV test file", outcome="false_positive") for i in range(22)]
        rows += [alert(50, T0, "P2", 5, 10, rule="Real thing", outcome="true_positive")]
        r = self.analyse(rows)
        noisy = {x["rule"]: x for x in r["rules"]}
        self.assertTrue(noisy["AV test file"]["suppress_candidate"])
        self.assertFalse(noisy["Real thing"]["suppress_candidate"])
        self.assertTrue(any("mostly noise" in f["text"] for f in r["findings"]))

    def test_daily_heatmap_and_previous_period(self):
        rows = [alert(i, T0 - timedelta(days=d), "P3", 10, tags="ai" if d < 7 else "") for d in range(14) for i in range(3)]
        r = self.analyse(rows, days=7)
        self.assertEqual(len(r["daily"]), 7)
        self.assertEqual(sum(d["total"] for d in r["daily"]), 21)
        self.assertEqual(sum(map(sum, r["heatmap"])), 21)
        self.assertEqual(r["previous"]["count"], 21)
        self.assertTrue(any("AI-related alerts up" in f["text"] for f in r["findings"]))

    def test_validation_and_empty(self):
        with self.assertRaises(ValueError):
            metrics.analyse([], 0)
        self.assertTrue(metrics.analyse([], 7)["empty"])

    def test_sample_month_tells_the_story(self):
        alerts, problems = metrics.read_csv(metrics.sample_csv())
        self.assertEqual(problems, [])
        r = metrics.analyse(alerts, 30)
        self.assertEqual(len(r["bursts"]), 2)
        self.assertGreater(r["current"]["tta_after_hours_s"], r["current"]["tta_office_s"])
        self.assertEqual(r["breakout"]["average_s"], 29 * 60)


class Exports(unittest.TestCase):
    def test_csv_and_markdown(self):
        alerts, _ = metrics.read_csv(make_csv([alert(1, T0, "P1", 5, rule="=HYPERLINK(evil)")]))
        r = metrics.analyse(alerts, 7)
        self.assertTrue(metrics.daily_csv(r).startswith("date,total,P1"))
        md = metrics.markdown(r)
        self.assertIn("# SOC metrics, last 7 days", md)
        self.assertIn("29 minutes average", md)


class FromSla(unittest.TestCase):
    def test_reads_the_alert_queue(self):
        st = metrics._sla.Store(Path(tempfile.mkdtemp()) / "q.json")
        st.create("Prompt injection in helpdesk bot", "AI gateway", "P2")
        st.acknowledge("ALR-0001", "me")
        alerts = metrics.from_sla(str(st.path))
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0]["ai"])
        self.assertIsNotNone(alerts[0]["acknowledged"])
        self.assertEqual(metrics.from_sla(str(Path(tempfile.mkdtemp()) / "missing.json")), [])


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
        resp, body = self.post("analyse", {"source": "sample", "days": 14})
        self.assertEqual(resp.status, 200)
        self.assertEqual(len(json.loads(body)["daily"]), 14)
        resp, body = self.post("analyse", {"source": "csv", "csv": make_csv([alert(1, T0, "P1", 5)]), "days": 7})
        self.assertEqual(json.loads(body)["current"]["count"], 1)
        resp, body = self.post("analyse", {"source": "sla"})
        self.assertTrue(json.loads(body)["empty"])
        resp, body = self.post("export", {"source": "sample", "format": "markdown"})
        self.assertIn(b"# SOC metrics", body)
        self.assertEqual(self.post("export", {"source": "sample", "format": "exe"})[0].status, 400)
        self.assertEqual(self.post("analyse", {"source": "disk"})[0].status, 400)
        self.assertEqual(self.post("analyse", {"source": "csv"})[0].status, 400)

    def test_request_checks(self):
        self.assertEqual(self.post("analyse", {}, host="evil.example")[0].status, 403)
        self.assertEqual(self.post("analyse", {}, headers={"Origin": "http://evil.example"})[0].status, 403)


class Hygiene(unittest.TestCase):
    def test_no_hidden_unicode(self):
        for path in list(HERE.glob("*.py")) + list(HERE.glob("ui/*")) + list(HERE.glob("*.md")) + [HERE / "tool.json"]:
            if path.exists():
                bad = [c for c in path.read_text(encoding="utf-8") if c in "\u200b\u200c\u200d\u2060\ufeff\u202e" or 0xE0000 <= ord(c) <= 0xE007F]
                self.assertEqual(bad, [], path.name)

    def test_ui_never_uses_innerhtml(self):
        self.assertNotIn("innerHTML", (HERE / "ui" / "app.js").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
