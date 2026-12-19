import base64
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cmdlen as c  # noqa: E402

R = c.analyse(c.PE.parse(c.PE.to_csv()))
H = "time,host,image,command_line\n"


class Sample(unittest.TestCase):
    def test_finds_the_planted_commands(self):
        hosts = [f["title"] for f in R["findings"]]
        self.assertEqual(hosts[0], "powershell.exe on fin-laptop-07")
        self.assertIn("bash.exe on dev-07", hosts)
        self.assertIn("powershell.exe on admin-jump-01", hosts)
        self.assertEqual(len(hosts), 3)  # admins' longer daily scripts are normal for them

    def test_payload_is_decoded_and_defanged(self):
        f = R["findings"][0]
        decoded = dict(f["fields"])["Decoded"]
        self.assertIn("DownloadString", decoded)
        self.assertIn("hxxp://198.51.100.77", decoded)
        self.assertTrue(any("runs it straight away" in w for w in f["why"]))


class Logic(unittest.TestCase):
    def test_decode(self):
        enc = base64.b64encode("Write-Output hello from a test, nothing more to see here".encode("utf-16-le")).decode()
        self.assertEqual(c.decode(f"powershell -enc {enc}"), ["Write-Output hello from a test, nothing more to see here"])
        self.assertEqual(c.decode("no blobs here"), [])

    def test_quiet_when_normal(self):
        rows = H + "".join(f"2026-12-01T10:00:{n:02d}Z,h,cmd.exe,cmd.exe /c dir C:\\temp\\{n}\n" for n in range(40))
        r = c.analyse(c.PE.parse(rows))
        self.assertEqual(r["findings"], [])
        self.assertEqual(r["verdict"]["level"], "good")

    def test_bad_input(self):
        for bad in ("", "time,host\n1,2\n"):
            with self.assertRaises(ValueError):
                c.analyse(c.PE.parse(bad))


if __name__ == "__main__":
    unittest.main()
