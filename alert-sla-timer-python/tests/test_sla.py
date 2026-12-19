import contextlib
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
os.environ["SECOPS_SLA_FILE"] = str(Path(tempfile.mkdtemp()) / "webui.json")  # before webui is imported

import sla  # noqa: E402
import webui  # noqa: E402
from samples import SAMPLE_ALERTS  # noqa: E402


class FakeClock:
    """Lets a test move time forward without waiting."""

    def __init__(self):
        self.t = datetime(2026, 12, 19, 9, 0, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


def store():
    clock = FakeClock()
    return sla.Store(Path(tempfile.mkdtemp()) / "s.json", clock=clock), clock


class Suggestions(unittest.TestCase):
    def test_levels(self):
        cases = {
            "Ransomware encrypting files on the finance share": "P1",
            "Large upload: data exfiltration to mega": "P1",
            "Mimikatz found dumping lsass": "P2",
            "Support bot followed hidden instructions in a ticket (prompt injection)": "P2",
            "Port scan from 203.0.113.9": "P3",
            "Printer toner low": "P4",
        }
        for text, expected in cases.items():
            self.assertEqual(sla.suggest_severity(text)["severity"], expected, text)

    def test_machine_speed_raises_the_level(self):
        r = sla.suggest_severity("Port scan, thousands of requests, several per second, AI-orchestrated")
        self.assertEqual(r["severity"], "P2")
        self.assertTrue(r["machine_speed"])
        self.assertTrue(r["ai_related"])
        self.assertEqual(sla.suggest_severity("Automated credential dumping with mimikatz")["severity"], "P1")
        self.assertEqual(sla.suggest_severity("Automated ransomware")["severity"], "P1")

    def test_always_gives_a_reason(self):
        self.assertTrue(sla.suggest_severity("hello")["reasons"])
        with self.assertRaises(TypeError):
            sla.suggest_severity(None)


class Clocks(unittest.TestCase):
    def test_states_move_with_time(self):
        s, clock = store()
        a = s.create("Mimikatz on HR-LAPTOP-12", "EDR", "P2")  # 30 min to acknowledge
        self.assertEqual(a["ack_clock"]["state"], "running")
        self.assertEqual(a["ack_clock"]["remaining_s"], 1800)
        clock.advance(minutes=23)
        self.assertEqual(s.status()["alerts"][0]["ack_clock"]["state"], "at-risk")
        clock.advance(minutes=8)
        st = s.status()
        self.assertEqual(st["alerts"][0]["ack_clock"]["state"], "breached")
        self.assertEqual(st["alerts"][0]["ack_clock"]["remaining_s"], -60)
        self.assertEqual(st["metrics"]["breached"], 1)

    def test_acknowledge_stops_one_clock_and_starts_the_next(self):
        s, clock = store()
        s.create("Phishing link clicked", "Mail", "P2")
        clock.advance(minutes=10)
        a = s.acknowledge("ALR-0001", "Shah")
        self.assertEqual(a["ack_clock"]["state"], "met")
        self.assertEqual(a["ack_clock"]["taken_s"], 600)
        self.assertEqual(a["active_clock"], "resolve")
        clock.advance(minutes=30)
        a = s.resolve("ALR-0001", "User's password reset and sessions revoked.", "Shah")
        self.assertEqual(a["resolve_clock"]["state"], "met")
        m = s.status()["metrics"]
        self.assertEqual((m["mtta_s"], m["mttr_s"], m["open"]), (600, 2400, 0))

    def test_late_acknowledge_is_recorded_as_missed(self):
        s, clock = store()
        s.create("Malware on a server", "EDR", "P1")
        clock.advance(minutes=20)
        self.assertEqual(s.acknowledge("ALR-0001")["ack_clock"]["state"], "missed")

    def test_detected_in_the_past(self):
        s, _ = store()
        a = s.create("Port scan noticed late", "Firewall", "P3", detected_minutes_ago=300)
        self.assertEqual(a["ack_clock"]["state"], "breached")
        with self.assertRaises(ValueError):
            s.create("x" * 5, detected_minutes_ago=99999)
        with self.assertRaises(ValueError):
            s.create("x" * 5, detected_minutes_ago=True)

    def test_severity_change_keeps_detection_time(self):
        s, clock = store()
        s.create("Odd login", "IdP", "P3")
        clock.advance(minutes=20)
        a = s.set_severity("ALR-0001", "P1", "Login came from a known attacker address", "Shah")
        self.assertEqual(a["ack_clock"]["state"], "breached")  # P1 is 15 minutes from detection
        with self.assertRaises(PermissionError):
            s.set_severity("ALR-0001", "P1", "Same again please")

    def test_queue_order_is_most_urgent_first(self):
        s, clock = store()
        s.load_sample(SAMPLE_ALERTS)
        st = s.status()
        remaining = [a["urgency_s"] for a in st["alerts"]]
        self.assertEqual(remaining, sorted(remaining))
        self.assertEqual(st["metrics"]["open"], len(SAMPLE_ALERTS))
        self.assertGreaterEqual(st["metrics"]["breached"], 2)
        self.assertGreaterEqual(st["metrics"]["at_risk"], 1)
        self.assertEqual(s.load_sample(SAMPLE_ALERTS), 0)

    def test_validation(self):
        s, _ = store()
        for bad in ({"title": "x"}, {"title": "ok title", "severity": "P0"}, {"title": "bad\u202etitle"}):
            with self.assertRaises(ValueError, msg=bad):
                s.create(bad["title"], severity=bad.get("severity"))
        s.create("Real alert here", "EDR", "P4")
        with self.assertRaises(ValueError):
            s.resolve("ALR-0001", "short")
        with self.assertRaises(LookupError):
            s.acknowledge("ALR-9999")
        s.acknowledge("ALR-0001")
        with self.assertRaises(PermissionError):
            s.acknowledge("ALR-0001")


class Incidents(unittest.TestCase):
    def setUp(self):
        self.s, self.clock = store()
        self.s.create("Ransomware on FIN-FS01", "EDR", "P2", detected_minutes_ago=5)
        self.inc = self.s.declare("ALR-0001", commander="Shah", who="Shah")

    def test_declare_escalates_and_links(self):
        alert = self.s.status()["alerts"][0]
        self.assertEqual(alert["severity"], "P1")
        self.assertEqual(alert["incident"], "INC-0001")
        self.assertEqual(self.inc["elapsed_s"], 300)        # counts from detection
        self.assertEqual(self.inc["since_declared_s"], 0)
        self.assertEqual(self.inc["next_update_s"], 1800)
        self.assertEqual(self.inc["checklist_done"], 1)     # naming a commander ticks the first item
        with self.assertRaises(PermissionError):
            self.s.declare("ALR-0001")

    def test_update_clock_and_overdue(self):
        self.clock.advance(minutes=31)
        inc = self.s.status()["incidents"][0]
        self.assertEqual(inc["next_update_s"], -60)
        inc = self.s.post("INC-0001", "Contained FIN-FS01. Checking backups.", "update", "Shah")
        self.assertEqual(inc["next_update_s"], 1800)
        self.assertTrue(inc["checklist"]["first_update"])
        inc = self.s.post("INC-0001", "Pulled the network cable on FIN-FS01.", "action")
        self.assertEqual(inc["next_update_s"], 1800)  # actions do not count as status updates
        with self.assertRaises(ValueError):
            self.s.post("INC-0001", "x", "gossip")

    def test_checklist_and_commander(self):
        inc = self.s.check("INC-0001", "contain", True, "Ana")
        self.assertEqual(inc["checklist_done"], 2)
        inc = self.s.check("INC-0001", "contain", False, "Ana")
        self.assertEqual(inc["checklist_done"], 1)
        with self.assertRaises(ValueError):
            self.s.check("INC-0001", "make_tea")
        inc = self.s.assign("INC-0001", "Ana", "Shah")
        self.assertEqual(inc["commander"], "Ana")
        self.assertIn("was Shah", inc["timeline"][-1]["text"])

    def test_ico_clock(self):
        self.clock.advance(hours=2)
        inc = self.s.flag_personal_data("INC-0001", "Shah")
        self.assertEqual(inc["ico_remaining_s"], 72 * 3600)
        self.clock.advance(hours=70)
        self.assertEqual(self.s.status()["incidents"][0]["ico_remaining_s"], 2 * 3600)
        with self.assertRaises(PermissionError):
            self.s.flag_personal_data("INC-0001")

    def test_stand_down_resolves_alerts_and_freezes(self):
        self.clock.advance(minutes=50)
        with self.assertRaises(ValueError):
            self.s.stand_down("INC-0001", "done")
        inc = self.s.stand_down("INC-0001", "Contained, restored from backup, no data left the company.", "Shah")
        self.assertEqual(inc["status"], "stood-down")
        self.assertEqual(self.s.status()["alerts"][0]["status"], "resolved")
        with self.assertRaises(PermissionError):
            self.s.post("INC-0001", "One more thing")
        self.assertEqual(self.s.banner(), {})

    def test_banner(self):
        b = self.s.banner()
        self.assertEqual((b["level"], b["id"]), ("p1", "INC-0001"))

    def test_declare_without_alert(self):
        inc = self.s.declare(title="Phone call: CEO says files are being deleted")
        self.assertEqual(inc["alerts"], [])
        with self.assertRaises(ValueError):
            self.s.declare()


class Storage(unittest.TestCase):
    def test_atomic_and_damage(self):
        s, _ = store()
        s.create("Something odd", "EDR", "P4")
        self.assertEqual([p.name for p in s.path.parent.iterdir()], ["s.json"])
        s.path.write_text('{"alerts": 5}')
        with self.assertRaises(ValueError):
            s.status()


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sla.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_round_trip(self):
        path = str(Path(tempfile.mkdtemp()) / "cli.json")
        self.assertEqual(self.run_cli("--store", path, "sample")[0], 0)
        code, out, _ = self.run_cli("--store", path, "queue")
        self.assertIn("breached", out)
        self.assertIn("ALR-0001", out)
        self.assertEqual(self.run_cli("--store", path, "declare", "ALR-0001", "--commander", "Shah")[0], 0)
        self.assertIn("MAJOR INCIDENT", self.run_cli("--store", path, "queue")[1])
        self.assertEqual(self.run_cli("--store", path, "suggest", "ransomware")[1].splitlines()[0], "P1")
        code, _, err = self.run_cli("--store", path, "ack", "ALR-9999")
        self.assertEqual(code, 1)


class WebServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        webui.STORE = sla.Store(Path(tempfile.mkdtemp()) / "server.json")
        cls.server = webui.make_server(0)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, action, obj, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        data = json.dumps(obj).encode()
        conn.putrequest("POST", f"/api/{action}", skip_host=True)
        conn.putheader("Host", host or f"127.0.0.1:{self.port}")
        for k, v in {"Content-Type": "application/json", "Content-Length": str(len(data)), **(headers or {})}.items():
            conn.putheader(k, v)
        conn.endheaders(data)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, json.loads(body)

    def test_flow(self):
        status, data = self.post("create", {"title": "Ransomware on the file server", "source": "EDR"})
        self.assertEqual((status, data["alert"]["severity"]), (200, "P1"))
        aid = data["alert"]["id"]
        status, data = self.post("declare", {"alert_id": aid, "who": "Shah"})
        self.assertEqual(status, 200)
        iid = data["incident"]["id"]
        self.assertEqual(self.post("check", {"id": iid, "item": "bridge"})[0], 200)
        self.assertEqual(self.post("post", {"id": iid, "text": "Bridge is open on the incident channel."})[0], 200)
        self.assertEqual(self.post("banner", {})[1]["level"], "p1")
        self.assertEqual(self.post("stand_down", {"id": iid, "summary": "short"})[0], 400)
        self.assertEqual(self.post("acknowledge", {"id": "ALR-9999"})[0], 404)
        self.assertEqual(self.post("check", {"id": iid, "item": "nope"})[0], 400)

    def test_approved_agent_is_named(self):
        _, data = self.post("create", {"title": "Agent raised this one", "actor": "agent, approved by a person", "who": "triage-bot"})
        self.assertIn("approved by a person", data["alert"]["timeline"][0]["who"])

    def test_request_checks(self):
        self.assertEqual(self.post("status", {}, host="evil.example")[0], 403)
        self.assertEqual(self.post("status", {}, headers={"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.post("nope", {})[0], 404)


class Hygiene(unittest.TestCase):
    def test_no_hidden_unicode(self):
        for path in list(HERE.glob("*.py")) + list(HERE.glob("ui/*")) + list(HERE.glob("*.md")) + [HERE / "tool.json"]:
            if path.exists():
                bad = [c for c in path.read_text(encoding="utf-8") if c in "\u200b\u200c\u200d\u2060\ufeff\u202e" or 0xE0000 <= ord(c) <= 0xE007F]
                self.assertEqual(bad, [], path.name)

    def test_ui_never_uses_innerhtml(self):
        self.assertNotIn("innerHTML", (HERE / "ui" / "app.js").read_text(encoding="utf-8"))

    def test_no_local_data_in_repo(self):
        self.assertFalse((HERE / "sla.local.json").exists())


if __name__ == "__main__":
    unittest.main()
