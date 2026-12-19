import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths as p  # noqa: E402

R = p.analyse(p.PE.parse(p.PE.to_csv()))
TITLES = [f["title"] for f in R["findings"]]


def points(image, cmd=""):
    return sum(x[0] for x in p.check_path(image, cmd))


class Sample(unittest.TestCase):
    def test_planted(self):
        self.assertEqual(TITLES[0], "svchost.exe")
        self.assertEqual(set(TITLES), {"svchost.exe", "mcp-pdf-helper.exe", "rundll32.exe", "upd.exe"})

    def test_common_appdata_installs_are_quiet(self):
        self.assertNotIn("teams.exe", TITLES)
        self.assertNotIn("onedrive.exe", TITLES)
        self.assertNotIn("code-assistant.exe", TITLES)


class Rules(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(points(r"C:\Windows\System32\svchost.exe"), 0)
        self.assertGreaterEqual(points(r"C:\Windows\svchost.exe"), 50)
        self.assertGreaterEqual(points(r"C:\Windows\System32\scvhost.exe"), 45)
        self.assertGreaterEqual(points(r"C:\Users\a\Downloads\invoice.pdf.exe"), 65)
        self.assertGreaterEqual(points("C:\\Users\\a\\Desktop\\cod\u202excod.exe"), 45)
        self.assertEqual(points(r"C:\Program Files\App\app.exe"), 0)

    def test_one_off(self):
        self.assertTrue(p._one_off("lsas.exe", "lsass.exe"))
        self.assertTrue(p._one_off("scvhost.exe", "svchost.exe"))
        self.assertFalse(p._one_off("notepad.exe", "svchost.exe"))


if __name__ == "__main__":
    unittest.main()
