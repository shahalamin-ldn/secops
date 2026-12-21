import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

import anomaly  # noqa: E402
import webui  # noqa: E402

SAMPLE = anomaly.build_sample()
RESULT = anomaly.detect(SAMPLE)
HEADER = ",".join(anomaly.COLUMNS) + "\n"


def by_rule(result=RESULT):
    out = {}
    for inc in result["incidents"]:
        for f in inc["findings"]:
            out.setdefault(f["rule"], []).append((inc["subject"], inc["severity"]))
    return out


def log(*rows):
    return HEADER + "\n".join(",".join(r) for r in rows) + "\n"


class EveryPlantedAttackIsCaught(unittest.TestCase):
    """The sample hides nine attacks in a normal week. Each must become an incident."""

    def test_brute_force_that_worked(self):
        self.assertIn(("user:jonas.ek", "critical"), by_rule()["guessed-it"])

    def test_impossible_travel(self):
        self.assertIn("user:mei.chen", [s for s, _ in by_rule()["impossible-travel"]])

    def test_password_spraying_and_the_account_it_cracked(self):
        self.assertIn("ip:198.51.100.23", [s for s, _ in by_rule()["password-spraying"]])
        self.assertIn(("user:kwame.osei", "critical"), by_rule()["spray-succeeded"])

    def test_distributed_brute_force(self):
        self.assertIn("user:tom.baker", [s for s, _ in by_rule()["distributed-brute-force"]])

    def test_low_and_slow(self):
        self.assertIn("user:owen.price", [s for s, _ in by_rule()["low-and-slow"]])

    def test_mfa_fatigue_then_approval(self):
        self.assertIn(("user:aisha.khan", "critical"), by_rule()["mfa-fatigue"])

    def test_credential_stuffing(self):
        self.assertEqual(len(by_rule()["credential-stuffing"]), 1)

    def test_text_aimed_at_an_ai_reviewer(self):
        self.assertEqual(len(by_rule()["text-aimed-at-ai"]), 1)

    def test_timer_like_spraying_looks_automated(self):
        self.assertIn("ip:198.51.100.23", [s for s, _ in by_rule()["machine-speed"]])

    def test_odd_hours_alone_is_only_a_note(self):
        self.assertTrue(any("03:12" in n["title"] for n in RESULT["notes"]))
        self.assertNotIn("user:priya.shah", [i["subject"] for i in RESULT["incidents"]])


class NoFalseAlarms(unittest.TestCase):
    def test_a_normal_week_raises_nothing(self):
        week = "".join(l + "\n" for l in SAMPLE.splitlines() if l.startswith(("timestamp", "2026-12-1")))
        self.assertEqual(anomaly.detect(week)["incidents"], [])

    def test_allowlisted_service_account_is_not_alerted(self):
        self.assertEqual(RESULT["suppressed"], ["svc-backup"])
        self.assertNotIn("user:svc-backup", [i["subject"] for i in RESULT["incidents"]])

    def test_without_the_allowlist_it_would_alert(self):
        subjects = [i["subject"] for i in anomaly.detect(SAMPLE, allowlist=[])["incidents"]]
        self.assertIn("user:svc-backup", subjects)

    def test_own_login_during_someone_elses_guessing_is_not_guessed_it(self):
        rows = [("2026-12-21 09:0%d:00" % i, "a", "failure", "203.0.113.9", "US", "curl") for i in range(4)]
        rows.append(("2026-12-21 09:30:00", "a", "success", "192.0.2.5", "GB", "Mac"))
        self.assertNotIn("guessed-it", by_rule(anomaly.detect(log(*rows))))

    def test_one_typo_then_success_is_normal(self):
        rows = [("2026-12-21 09:00:00", "a", "failure", "192.0.2.5", "GB", "Mac"), ("2026-12-21 09:00:20", "a", "success", "192.0.2.5", "GB", "Mac")]
        self.assertEqual(anomaly.detect(log(*rows))["incidents"], [])


class Rules(unittest.TestCase):
    def test_rolling_window_catches_what_clock_hours_miss(self):
        rows = [(t, "a", "failure", "203.0.113.9", "US", "curl") for t in
                ("2026-12-21 09:57:00", "2026-12-21 09:58:00", "2026-12-21 09:59:00", "2026-12-21 10:00:30", "2026-12-21 10:01:30")]
        r = anomaly.detect(log(*rows))
        self.assertEqual(r["version1"]["alerts"], 0)
        self.assertIn("brute-force", by_rule(r))

    def test_machine_speed(self):
        rows = [("2026-12-21 09:00:0%d" % i, "a", "failure", "203.0.113.9", "US", "curl") for i in range(6)]
        self.assertIn("machine-speed", by_rule(anomaly.detect(log(*rows))))

    def test_incidents_combine_signals_and_score(self):
        jonas = next(i for i in RESULT["incidents"] if i["subject"] == "user:jonas.ek")
        self.assertGreaterEqual(len(jonas["signals"]), 3)
        self.assertEqual(jonas["score"], 100)
        self.assertIn("T1110.001", jonas["attack"])

    def test_version1_misses_most_of_the_attacks(self):
        self.assertEqual(set(RESULT["version1"]["users"]), {"jonas.ek", "tom.baker", "svc-backup"})


class RandomLogs(unittest.TestCase):
    def test_finds_nearly_everything_with_no_false_alarms(self):
        found = total = 0
        for seed in range(60):
            s = anomaly.random_sample(seed)
            m = anomaly.mark(anomaly.detect(s["csv"]), s["key"])
            found, total = found + m["found"], total + m["total"]
            self.assertEqual(m["false_alarms"], [], seed)
        self.assertGreaterEqual(found / total, 0.97)

    def test_same_seed_same_log_and_some_logs_are_quiet(self):
        self.assertEqual(anomaly.random_sample(5), anomaly.random_sample(5))
        self.assertTrue(any(not anomaly.random_sample(s)["key"] for s in range(40)))

    def test_fixed_sample_answer_key(self):
        m = anomaly.mark(RESULT, anomaly._sample_key())
        self.assertEqual((m["found"], m["total"], m["false_alarms"]), (9, 9, []))


class OtherLogFormats(unittest.TestCase):
    ENTRA = ("Date (UTC),Request ID,User,Username,Status,IP address,Location,User agent\n"
             + "".join(f"2026-12-21T09:1{i}:00Z,r,Jonas Ek,jonas@contoso.example,Failure,203.0.113.5,\"Moscow, Moscow, RU\",Firefox\n" for i in range(6))
             + "2026-12-21T09:20:00.123Z,r,Jonas Ek,jonas@contoso.example,Success,203.0.113.5,\"Moscow, Moscow, RU\",Firefox\n"
             + "2026-12-21T09:21:00Z,r,A B,ab@contoso.example,Interrupted,192.0.2.1,\"London, England, GB\",Edge\n")

    def test_reads_an_entra_style_export(self):
        r = anomaly.detect(self.ENTRA)
        self.assertEqual(r["read"]["columns"]["username"], "Username")   # not the display-name column
        self.assertEqual(r["read"]["columns"]["country"], "Location")
        self.assertEqual(r["read"]["skipped"], 1)                        # "Interrupted" is neither
        self.assertIn("guessed-it", by_rule(r))

    def test_three_columns_are_enough(self):
        rows = "timestamp,username,result\n" + "".join(f"2026-12-21 09:0{i}:00,a,failure\n" for i in range(5))
        r = anomaly.detect(rows)
        self.assertEqual(r["read"]["missing"], ["source_ip", "country", "user_agent"])
        self.assertIn("brute-force", by_rule(r))

    def test_explains_a_file_it_cannot_read(self):
        with self.assertRaisesRegex(ValueError, "couldn't find a column for"):
            anomaly.detect("when,who\n1,2\n")


class Inputs(unittest.TestCase):
    def test_rejects_bad_logs(self):
        for text in ("a,b\n1,2\n", HEADER + "nope,a,failure,1.2.3.4,GB,x\n", HEADER + "2026-12-21 09:00:00,a,maybe,1.2.3.4,GB,x\n"):
            with self.assertRaises(ValueError):
                anomaly.detect(text)

    def test_web_api(self):
        self.assertEqual(webui.run_action("detect", {"csv": SAMPLE})[0], 200)
        self.assertEqual(webui.run_action("sample", {})[0], 200)
        self.assertEqual(webui.run_action("random", {"seed": 3})[0], 200)
        self.assertEqual(webui.run_action("random", {"seed": -1})[0], 400)
        s = anomaly.random_sample(3)
        self.assertEqual(webui.run_action("mark", {"csv": s["csv"], "key": s["key"]})[0], 200)
        self.assertEqual(webui.run_action("mark", {"csv": s["csv"], "key": "nope"})[0], 400)
        for body in ({}, {"csv": SAMPLE, "allowlist": "svc"}, {"csv": SAMPLE, "allowlist": ["x" * 65]}):
            self.assertEqual(webui.run_action("detect", body)[0], 400, body)

    def test_sample_file_matches_the_built_in_sample(self):
        self.assertEqual((HERE / "logins_v2.csv").read_text(encoding="utf-8"), SAMPLE)


if __name__ == "__main__":
    unittest.main()
