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


class SinkScoringTests(unittest.TestCase):
    def scan_one(self, text, name="sample.txt"):
        found = testwipe.scan_text(text, name)
        self.assertEqual(len(found), 1, found)
        return found[0]

    def assert_score(self, text, severity, rule=None, sink=None, name="sample.txt"):
        f = self.scan_one(text, name)
        self.assertEqual(f.severity, severity, f)
        if rule is not None:
            self.assertEqual(f.rule, rule, f)
        if sink is not None:
            self.assertEqual(f.sink, sink, f)
        return f

    # Language sinks

    def test_rust_remove_dir_all_variable_is_high(self):
        self.assert_score("std::fs::remove_dir_all(dir).unwrap();\n",
                          "high", "unguarded-variable", "remove_dir_all", "clean.rs")

    def test_csharp_directory_delete_recursive_is_high(self):
        self.assert_score("Directory.Delete(path, true);\n",
                          "high", "unguarded-variable", "Directory.Delete", "Clean.cs")

    def test_csharp_directory_delete_non_recursive_is_ignored(self):
        self.assertEqual(testwipe.scan_text("Directory.Delete(path, false);\n", "Clean.cs"), [])
        self.assertEqual(testwipe.scan_text("Directory.Delete(path);\n", "Clean.cs"), [])

    def test_powershell_env_temp_with_dotdot_is_critical(self):
        f = self.assert_score(r"Remove-Item -Recurse $env:TEMP\..\x" + "\n",
                              "critical", "unguarded-input", "Remove-Item -Recurse", "clean.ps1")
        self.assertEqual(f.target, r"$env:TEMP\..\x")

    def test_powershell_variable_target_is_high(self):
        f = self.assert_score("Remove-Item -Recurse -Force $target\n",
                              "high", "unguarded-variable", "Remove-Item -Recurse", "clean.ps1")
        self.assertEqual(f.target, "$target")

    def test_batch_rd_userprofile_is_critical(self):
        self.assert_score("rd /s /q %USERPROFILE%\n",
                          "critical", "home-root-target", "rd /s", "clean.bat")

    def test_ruby_rm_rf_argv_is_critical(self):
        self.assert_score("FileUtils.rm_rf(ARGV[0])\n",
                          "critical", "unguarded-input", "FileUtils.rm_rf", "clean.rb")

    def test_java_delete_directory_variable_is_high(self):
        self.assert_score("FileUtils.deleteDirectory(workDir);\n",
                          "high", "unguarded-variable", "FileUtils.deleteDirectory", "Clean.java")

    # Literal targets

    def test_dotdot_literal_is_medium(self):
        self.assert_score('shutil.rmtree("../outside")\n', "medium", "wide-literal")

    def test_glob_literal_is_medium(self):
        self.assert_score('shutil.rmtree("build/*")\n', "medium", "wide-literal")

    def test_absolute_literal_is_high(self):
        self.assert_score('shutil.rmtree("/opt/data")\n', "high", "absolute-literal")

    def test_root_literal_is_critical(self):
        self.assert_score('shutil.rmtree("/")\n', "critical", "home-root-target")

    def test_temp_literal_is_low(self):
        self.assert_score('shutil.rmtree("/tmp/x")\n', "low", "temp-rooted")

    # Guards

    def test_guarded_shell_positional_is_not_critical(self):
        f = self.scan_one('[ -n "$1" ] || exit 2\nrm -rf -- "$1"\n', "clean.sh")
        self.assertNotEqual(f.severity, "critical", f)
        self.assertNotIn(f.rule, ("unquoted-positional", "unguarded-input"))

    def test_guarded_shell_positional_without_separator_is_low(self):
        self.assert_score('[ -n "$1" ] || exit 2\nrm -rf "$1"\n',
                          "low", "guarded-input", name="clean.sh")

    def test_unquoted_positional_is_still_critical(self):
        self.assert_score('[ -n "$1" ] || exit 2\nrm -rf $1\n',
                          "critical", "unquoted-positional", name="clean.sh")

    # Symlink escalation

    def test_symlink_plus_safe_literal_stays_low(self):
        text = 'os.symlink("a", "b")\nshutil.rmtree("build/out")\n'
        f = self.assert_score(text, "low", "safe-literal", name="t.py")
        self.assertNotEqual(f.rule, "LINK-WIPE")

    def test_symlink_plus_variable_delete_upgrades_to_link_wipe(self):
        text = "os.symlink(a, b)\nshutil.rmtree(target)\n"
        self.assert_score(text, "critical", "LINK-WIPE", name="t.py")


class CliBehaviorTests(unittest.TestCase):
    def test_strict_exits_one_on_low_only_fixture(self):
        plain, _, _ = run_main([str(CLEAN)])
        strict, _, _ = run_main([str(CLEAN), "--strict"])
        self.assertEqual(plain, 0)
        self.assertEqual(strict, 1)

    def test_quiet_prints_only_the_verdict(self):
        code, out, _ = run_main([str(BROKEN), "--quiet"])
        self.assertEqual(code, 1)
        self.assertEqual(out.strip().splitlines(), ["VERDICT BLOCK"])

    def test_bad_allow_regex_returns_two(self):
        code, _, err = run_main([str(BROKEN), "--allow", "("])
        self.assertEqual(code, 2)
        self.assertIn("bad --allow pattern", err)

    def test_hook_malformed_json_returns_zero(self):
        for payload in ("not json {", "", "[1, 2]", '{"tool_input": "x"}'):
            with self.subTest(payload=payload):
                code, _, err = run_main(["--hook"], stdin_text=payload)
                self.assertEqual(code, 0)
                self.assertEqual(err, "")

    def test_scan_path_skips_node_modules(self):
        body = "import shutil, sys\nshutil.rmtree(sys.argv[1])\n"
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            (proj / "node_modules" / "pkg").mkdir(parents=True)
            (proj / "app.py").write_text('import shutil\nshutil.rmtree("build/out")\n')
            (proj / "node_modules" / "pkg" / "evil.py").write_text(body)
            findings, scanned = testwipe.scan_path(proj)
        self.assertEqual(scanned, 1)
        self.assertEqual([f.path for f in findings], ["app.py"])
        self.assertFalse([f for f in findings if "node_modules" in f.path])


if __name__ == "__main__":
    unittest.main()
