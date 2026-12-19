import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import diffcheck as d  # noqa: E402

R = d.compare(*d.sample())
H = "path,size,sha256,modified\n"


def kinds(r):
    return {(c["kind"], c["path"]) for c in r["changes"]}


class Sample(unittest.TestCase):
    def test_verdict_and_counts(self):
        self.assertEqual(R["verdict"]["level"], "bad")
        self.assertEqual(R["counts"], {"added": 83, "changed": 4, "deleted": 81, "renamed": 1})
        self.assertEqual(R["flags"]["encrypted"], 80)
        self.assertEqual(R["burst"]["files"], 81)

    def test_each_trick_is_flagged(self):
        flags = R["flags"]
        for f in ("ransom-note", "autostart", "hidden-characters", "ai-config", "log-deleted"):
            self.assertIn(f, flags)
        self.assertEqual(flags["ai-config"], 2)

    def test_disguised_name_is_spelled_out(self):
        c = next(c for c in R["changes"] if "shown" in c)
        self.assertIn("[U+202E]", c["shown"])

    def test_ordinary_work_is_not_flagged(self):
        quiet = {c["path"] for c in R["changes"] if not c["flags"]}
        self.assertIn("Finance/notes/budget-plan.docx", quiet)
        self.assertIn("Finance/archive/old-report.pdf", quiet)

    def test_flagged_first(self):
        seen_plain = False
        for c in R["changes"]:
            if not c["flags"]:
                seen_plain = True
            else:
                self.assertFalse(seen_plain)


class Compare(unittest.TestCase):
    def test_rename_by_fingerprint(self):
        r = d.compare(H + "a.txt,1,aa,\n", H + "b/a.txt,1,aa,\n")
        self.assertEqual(kinds(r), {("renamed", "b/a.txt")})

    def test_add_change_delete(self):
        r = d.compare(H + "a,1,aa,\nb,1,bb,\n", H + "a,2,ab,\nc,1,cc,\n")
        self.assertEqual(kinds(r), {("changed", "a"), ("added", "c"), ("deleted", "b")})
        self.assertEqual(r["verdict"]["level"], "good")

    def test_ai_configs(self):
        for p in ("AGENTS.md", "repo/CLAUDE.md", ".cursorrules", ".github/copilot-instructions.md", ".vscode/mcp.json", "x/.mcp.json", "claude_desktop_config.json"):
            self.assertTrue(any(f["flag"] == "ai-config" for f in d.flags_for(p, "changed")), p)
        self.assertFalse(d.flags_for("docs/agents-guide.md", "changed"))

    def test_machine_speed_without_ransom(self):
        after = H + "".join(f"f{n},2,x{n},2026-12-01T10:00:{n % 60:02d}Z\n" for n in range(60))
        before = H + "".join(f"f{n},1,y{n},2026-11-01T10:00:00Z\n" for n in range(60))
        r = d.compare(before, after)
        self.assertEqual(r["verdict"]["label"], "A lot changed very fast")

    def test_json_and_bad_input(self):
        r = d.compare('[{"path":"a","size":1,"sha256":"aa"}]', '[{"path":"a","size":1,"sha256":"aa"}]')
        self.assertEqual(r["changes"], [])
        for b, a in (("", H + "a,1,a,\n"), (H + "a,1,a,\n", "[{\"size\":1}]"), (H + "a,big,a,\n", H)):
            with self.assertRaises(ValueError):
                d.compare(b, a)

    def test_snapshot_reads_a_folder(self):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "sub").mkdir()
            (Path(t) / "sub" / "x.txt").write_text("hi")
            rows = d.snapshot(t)
            self.assertEqual([r["path"] for r in rows], ["sub/x.txt"])
            self.assertEqual(rows[0]["sha256"], "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4")
        with self.assertRaises(ValueError):
            d.snapshot("/definitely/not/here")


if __name__ == "__main__":
    unittest.main()
