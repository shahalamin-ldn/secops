import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rare as r  # noqa: E402

R = r.analyse(r.PE.parse(r.PE.to_csv()))
TITLES = [f["title"] for f in R["findings"]]
H = "time,host,image,sha256,signed\n"


class Sample(unittest.TestCase):
    def test_planted_programs_top_the_list(self):
        self.assertEqual(set(TITLES[:3]), {"mcp-pdf-helper.exe", "svchost.exe", "upd.exe"})

    def test_lookalike(self):
        fake = next(f for f in R["findings"] if f["title"] == "svchost.exe")
        self.assertTrue(any("lookalike" in w for w in fake["why"]))

    def test_long_standing_rare_tools_stay_quiet(self):
        for quiet in ("python.exe", "jenkins.exe", "git.exe", "node.exe", "code-assistant.exe"):
            self.assertNotIn(quiet, TITLES)


class Logic(unittest.TestCase):
    def test_widespread_is_ignored(self):
        rows = H + "".join(f"2026-12-01T10:00:00Z,h{n},C:\\Windows\\System32\\cmd.exe,aa,true\n" for n in range(30))
        self.assertEqual(r.analyse(r.PE.parse(rows))["findings"], [])

    def test_unsigned_newcomer(self):
        rows = H + "".join(f"2026-12-01T10:00:00Z,h{n},C:\\Windows\\System32\\cmd.exe,aa,true\n" for n in range(30))
        rows += "2026-12-01T11:00:00Z,h1,C:\\Users\\x\\Downloads\\tool.exe,bb,false\n"
        f = r.analyse(r.PE.parse(rows))["findings"]
        self.assertEqual(f[0]["title"], "tool.exe")
        self.assertGreaterEqual(f[0]["score"], 70)


if __name__ == "__main__":
    unittest.main()
