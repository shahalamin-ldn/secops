import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import recon as r  # noqa: E402


class Scope(unittest.TestCase):
    def test_loopback_allowed(self):
        self.assertEqual(r.check_scope("127.0.0.1"), ["127.0.0.1"])

    def test_public_and_unlisted_private_refused(self):
        for target in ("8.8.8.8", "1.1.1.1", "10.9.9.9", "192.168.1.1"):
            with self.assertRaises(PermissionError):
                r.check_scope(target)
        for junk in ("", "a b", "x;rm -rf /", "127.0.0.1,8.8.8.8"):
            with self.assertRaises(PermissionError):
                r.check_scope(junk)

    def test_port_limits(self):
        with self.assertRaises(ValueError):
            r.scan("127.0.0.1", list(range(1, 100)))
        with self.assertRaises(ValueError):
            r.scan("127.0.0.1", [70000])


class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r.stop_lab()
        cls.ports = r.start_lab({"ssh": 0, "web": 0, "ai": 0})

    @classmethod
    def tearDownClass(cls):
        r.stop_lab()

    def test_scan_finds_the_lab(self):
        res = r.scan("127.0.0.1", list(self.ports.values()), timeout=0.5, delay=0)
        titles = [f["title"] for f in res["findings"]]
        self.assertEqual(titles[0], f"AI tool server on {self.ports['ai']}")
        self.assertIn(f"Web server on {self.ports['web']}", titles)
        self.assertIn(f"SSH on {self.ports['ssh']}", titles)
        self.assertTrue(any("run_shell" in w for w in res["findings"][0]["why"]))

    def test_sample_report(self):
        res = r.API["analyse"]({"sample": True})
        self.assertEqual(res["tiles"][2][0], 1)


if __name__ == "__main__":
    unittest.main()
