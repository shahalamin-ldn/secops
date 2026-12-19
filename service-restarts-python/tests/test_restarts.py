import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import restarts as r  # noqa: E402

R = r.analyse(r.parse(r.sample_csv()))
BY = {f["title"]: f for f in R["findings"]}
H = "time,host,service,event,account\n"


class Sample(unittest.TestCase):
    def test_flagged(self):
        self.assertEqual(R["findings"][0]["title"], "EDRAgent on fin-laptop-07")
        self.assertEqual(set(BY), {"EDRAgent on fin-laptop-07", "AIGateway-Guardrails on app-chat-01", "BackupAgent on fin-laptop-07", "Sysmon on dc-01", "Spooler on fs-02"})

    def test_patch_night_ignored(self):
        self.assertGreater(R["tiles"][2][0], 100)
        self.assertTrue(R["notes"])

    def test_faults_vs_attacks(self):
        self.assertLessEqual(BY["Spooler on fs-02"]["score"], 50)
        self.assertTrue(any("not started again" in w for w in BY["Sysmon on dc-01"]["why"]))
        self.assertTrue(any("unchecked" in w for w in BY["AIGateway-Guardrails on app-chat-01"]["why"]))

    def test_series(self):
        self.assertEqual(len(BY["EDRAgent on fin-laptop-07"]["series"]), 15)


class Logic(unittest.TestCase):
    def test_security_left_down_once(self):
        rows = H + "".join(f"2026-12-0{d}T10:00:00Z,h,Spooler,stopped,SYSTEM\n2026-12-0{d}T10:00:05Z,h,Spooler,started,SYSTEM\n" for d in range(1, 5))
        rows += "2026-12-05T02:00:00Z,h,Sysmon,stopped,admin\n"
        f = r.analyse(r.parse(rows))["findings"]
        self.assertEqual(f[0]["title"], "Sysmon on h")

    def test_bad(self):
        for bad in ("", H + "2026-12-01T10:00:00Z,h,x,paused,\n", H + "nope,h,x,stopped,\n"):
            with self.assertRaises(ValueError):
                r.analyse(r.parse(bad))


if __name__ == "__main__":
    unittest.main()
