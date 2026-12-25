import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import testwipe  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
BROKEN = ROOT / "fixtures" / "broken"
CLEAN = ROOT / "fixtures" / "clean"


def run_main(argv, stdin_text=None):
    """Run testwipe.main and return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        if stdin_text is None:
            code = testwipe.main(argv)
        else:
            with mock.patch("sys.stdin", io.StringIO(stdin_text)):
                code = testwipe.main(argv)
    return code, out.getvalue(), err.getvalue()


def only(findings, severity=None, rule=None):
    return [f for f in findings
            if (severity is None or f.severity == severity)
            and (rule is None or f.rule == rule)]


class BrokenFixtureTests(unittest.TestCase):
    def setUp(self):
        self.findings, self.scanned = testwipe.scan_path(BROKEN)

    def test_verdict_is_block(self):
        self.assertEqual(self.scanned, 3)
        self.assertEqual(testwipe.verdict(self.findings), "BLOCK")

    def test_link_wipe_critical_in_kotlin(self):
        hits = only(self.findings, "critical", "LINK-WIPE")
        self.assertEqual([f.path for f in hits], ["SandboxEscapeTest.kt"])

    def test_positional_critical_in_shell(self):
        hits = only(self.findings, "critical", "unquoted-positional")
        self.assertEqual([f.path for f in hits], ["cleanup.sh"])

    def test_argv_critical_in_python(self):
        hits = only(self.findings, "critical", "unguarded-input")
        self.assertEqual([f.path for f in hits], ["wipe.py"])

    def test_cli_exit_code_is_one(self):
        code, _, _ = run_main([str(BROKEN)])
        self.assertEqual(code, 1)


class CleanFixtureTests(unittest.TestCase):
    def test_no_critical_or_high(self):
        findings, scanned = testwipe.scan_path(CLEAN)
        self.assertEqual(scanned, 1)
        self.assertEqual(only(findings, "critical"), [])
        self.assertEqual(only(findings, "high"), [])
        self.assertNotEqual(testwipe.verdict(findings), "BLOCK")

    def test_cli_exit_code_is_zero(self):
        code, _, _ = run_main([str(CLEAN)])
        self.assertEqual(code, 0)


class ScoringTests(unittest.TestCase):
    def scan(self, text, name="sample.txt"):
        return testwipe.scan_text(text, name)

    def test_shell_unguarded_variable_is_high(self):
        found = self.scan('rm -rf "$DIR"\n')
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].rule, "unguarded-variable")

    def test_shell_guard_lowers_severity(self):
        found = self.scan('[ -z "$DIR" ] && exit 1\nrm -rf "$DIR"\n')
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "low")
        self.assertEqual(found[0].rule, "guarded-target")

    def test_home_literal_is_critical(self):
        for text in ('shutil.rmtree("/home/alice")\n', "rm -rf ~\n"):
            with self.subTest(text=text):
                found = self.scan(text)
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].severity, "critical")
                self.assertEqual(found[0].rule, "home-root-target")

    def test_rmsync_without_recursive_is_ignored(self):
        self.assertEqual(self.scan("fs.rmSync(dir);\n"), [])
        self.assertEqual(self.scan("fs.rmSync(dir, { force: true });\n"), [])

    def test_rmsync_recursive_variable_is_high(self):
        found = self.scan("fs.rmSync(dir, { recursive: true });\n")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "high")
        self.assertEqual(found[0].sink, "fs.rmSync")

    def test_go_removeall_env_is_critical(self):
        text = 'package main\n\nfunc clean() {\n    os.RemoveAll(os.Getenv("WORK_DIR"))\n}\n'
        found = self.scan(text, "clean.go")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "critical")
        self.assertEqual(found[0].sink, "os.RemoveAll")

    def test_comment_lines_are_ignored(self):
        self.assertEqual(self.scan("# shutil.rmtree(sys.argv[1])\n"), [])
        self.assertEqual(self.scan("// os.RemoveAll(path)\n"), [])


class FilterTests(unittest.TestCase):
    def test_allow_pattern_drops_findings(self):
        findings, _ = testwipe.scan_path(BROKEN)
        self.assertTrue(only(findings, rule="unguarded-input"))
        kept, _ = testwipe.scan_path(BROKEN, allow=[r"^wipe\.py:"])
        self.assertEqual([f for f in kept if f.path == "wipe.py"], [])
        self.assertTrue([f for f in kept if f.path == "cleanup.sh"])

    def test_tests_only_filters_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            (proj / "tests").mkdir(parents=True)
            body = "import shutil, sys\nshutil.rmtree(sys.argv[1])\n"
            (proj / "app.py").write_text(body)
            (proj / "tests" / "test_a.py").write_text(body)
            all_findings, all_scanned = testwipe.scan_path(proj)
            some, some_scanned = testwipe.scan_path(proj, tests_only=True)
        self.assertEqual(all_scanned, 2)
        self.assertEqual(len(all_findings), 2)
        self.assertEqual(some_scanned, 1)
        self.assertEqual([f.path for f in some], ["tests/test_a.py"])


class CliTests(unittest.TestCase):
    def test_json_mode(self):
        code, out, _ = run_main([str(BROKEN), "--json"])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data["verdict"], "BLOCK")
        self.assertEqual(data["files_scanned"], 3)
        self.assertGreaterEqual(data["counts"]["critical"], 3)
        self.assertEqual(len(data["findings"]), sum(data["counts"].values()))

    def test_missing_path_returns_two(self):
        code, _, err = run_main([str(ROOT / "no-such-path-for-testwipe")])
        self.assertEqual(code, 2)
        self.assertIn("path not found", err)

    def test_hook_blocks_positional_delete_in_command(self):
        payload = json.dumps({"tool_name": "Bash",
                              "tool_input": {"command": "rm -rf $3"}})
        code, _, err = run_main(["--hook"], stdin_text=payload)
        self.assertEqual(code, 2)
        self.assertIn("unquoted-positional", err)

    def test_hook_blocks_positional_delete_in_written_file(self):
        payload = json.dumps({"tool_name": "Write",
                              "tool_input": {"file_path": "x.sh",
                                             "content": "#!/bin/sh\nrm -rf $3\n"}})
        code, _, _ = run_main(["--hook"], stdin_text=payload)
        self.assertEqual(code, 2)

    def test_hook_allows_clean_content(self):
        payload = json.dumps({"tool_name": "Write",
                              "tool_input": {"file_path": "t.py",
                                             "content": 'shutil.rmtree("build/test-output")\n'}})
        code, _, _ = run_main(["--hook"], stdin_text=payload)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
