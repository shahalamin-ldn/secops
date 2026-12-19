import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import playground as p  # noqa: E402


class Disguise(unittest.TestCase):
    def test_round_trip(self):
        for cmd in ("Write-Output hello", "Get-Date", "whoami"):
            for d in p.disguise(cmd)["disguises"]:
                r = p.reveal(d["text"])
                self.assertIn(cmd.split()[0].lower(), r["recovered"].lower(), d["name"])
                self.assertGreater(r["score"], 0, d["name"])

    def test_only_harmless_commands(self):
        for bad in ("IEX (iwr http://x)", "Remove-Item C:\\x", "Write-Output a; calc", "Get-Date | Out-File x", "net user x", "Write-Output $env:USERNAME",
                    "powershell -enc AAAA", "notepad.exe", "Write-Output " + "x" * 200):
            with self.assertRaises((PermissionError, ValueError)):
                p.disguise(bad)


class Reveal(unittest.TestCase):
    def test_plain_command(self):
        r = p.reveal("Get-Process")
        self.assertEqual((r["score"], r["verdict"]), (0, "Not disguised"))

    def test_layered(self):
        import base64
        inner = "W`ri`te-Output ('hel'+'lo')"
        enc = base64.b64encode(inner.encode("utf-16-le")).decode()
        r = p.reveal(f"powershell -enc {enc}")
        self.assertEqual(r["recovered"], "Write-Output ('hello')")
        self.assertGreaterEqual(r["score"], 50)

    def test_defanged_and_bad(self):
        self.assertNotIn("http://", p.reveal("cmd /c e^c^h^o http://x.example")["recovered"])
        with self.assertRaises(ValueError):
            p.reveal(" ")


if __name__ == "__main__":
    unittest.main()
