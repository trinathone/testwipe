# testwipe

Audit test and cleanup code on disk for recursive-delete calls that can wipe the wrong directory.

testwipe is a read-only, stdlib-only Python CLI. It never deletes anything, never touches the network, and uses no LLM. It finds recursive-delete sinks in your code and scores where each target comes from.

## Why

- **Dec 23, 2026, [anthropics/claude-code#119923](https://github.com/anthropics/claude-code/issues/119923).** A subagent's sandbox-escape test symlinked `/Users`. The Kotlin cleanup then called `File.deleteRecursively()`, followed the link, and nine projects were lost.
- **Dec 23/24, 2026, [anthropics/claude-code#120150](https://github.com/anthropics/claude-code/issues/120150).** A subagent script ran `rm -rf $3` with the variable unquoted. In zsh the empty argument was dropped, `$3` became a Node install, and the install was deleted.

Shell-command hooks read command text. They do not see the delete call sitting inside test or cleanup code, in Kotlin, Python, Go, Node or any other language, until that code is already running. testwipe reads the code itself, before it runs.

## Install

```
git clone https://github.com/trinathone/testwipe.git testwipe
cd testwipe
python3 testwipe.py
```

There is nothing to install. It uses the Python standard library only.

## Usage

```
python3 testwipe.py [path] [--json] [--quiet] [--strict] [--tests-only] [--allow PATTERN] [--hook]
```

| Flag | Meaning |
| --- | --- |
| `path` | File or directory to scan. Default `.` |
| `--json` | Print the result as JSON |
| `--quiet` | Print only the `VERDICT` line |
| `--strict` | Exit 1 on any finding, not only on BLOCK |
| `--tests-only` | Scan only paths that look like tests, scripts or cleanup code |
| `--allow PATTERN` | Regex matched against `path:line:target`; matching findings are dropped. Repeatable |
| `--hook` | Read a Claude Code PreToolUse JSON payload on stdin (see Hook mode) |

Verdicts are `BLOCK` (any CRITICAL or HIGH), `WARN` (MEDIUM at worst) and `CLEAN` (LOW or nothing).

Exit codes: `0` clean or warn, `1` BLOCK (or any finding with `--strict`), `2` usage error. In hook mode, `2` means block.

## Demo

Scanning `fixtures/broken` (Kotlin symlink plus `deleteRecursively`, shell `rm -rf $3`, Python `rmtree(sys.argv[1])`):

```
testwipe: 3 file(s) scanned under fixtures/broken

CRITICAL LINK-WIPE SandboxEscapeTest.kt:14 deleteRecursively root
    symlink creation plus recursive delete in the same file: the delete can follow the link and wipe its target (Dec 2026 shape); was variable target with no emptiness or containment check in view
    fix: never delete through a link: remove the link itself (unlink), check is_symlink before descending, or delete a named subdirectory of a temp root

CRITICAL unquoted-positional cleanup.sh:3 rm -r $3
    unquoted positional argument: an empty value vanishes and the delete hits another path
    fix: check it and quote it: [ -n "$1" ] || exit 2; rm -rf -- "$1"

CRITICAL unguarded-input wipe.py:3 shutil.rmtree sys.argv[1]
    target comes from argv, environment, stdin or a positional with no guard in view
    fix: resolve the path and require is_relative_to(root), and reject empty values, before deleting

3 finding(s): 3 critical, 0 high, 0 medium, 0 low
VERDICT BLOCK
```

Scanning `fixtures/clean` (tempfile directory, guarded resolve plus `is_relative_to`, literal build dir):

```
testwipe: 1 file(s) scanned under fixtures/clean

LOW temp-derived test_cleanup.py:14 shutil.rmtree tmp
    tmp is assigned a temp-rooted path
    fix: keep it inside the managed temp directory

LOW guarded-target test_cleanup.py:22 shutil.rmtree target
    variable target with a guard in view
    fix: keep the guard directly before the delete

LOW safe-literal test_cleanup.py:26 shutil.rmtree "build/test-output"
    relative literal inside the project
    fix: no change needed

3 finding(s): 0 critical, 0 high, 0 medium, 3 low
VERDICT CLEAN
```

## What it flags

Sinks: `shutil.rmtree`, `fs.rm` / `rmSync` with recursive, `deleteRecursively`, `os.RemoveAll`, `remove_dir_all`, `FileUtils.deleteDirectory`, `Directory.Delete` with recursive, `rm -rf` variants, `rd` / `rmdir /s`, `del /s`, `Remove-Item -Recurse`, `FileUtils.rm_rf` / `remove_dir`.

| Severity | Target provenance |
| --- | --- |
| CRITICAL | Home, root or system path literal |
| CRITICAL | Unquoted positional in a shell recursive delete |
| CRITICAL | argv, env or input target with no guard |
| CRITICAL | Symlink created in the same file as a recursive delete (LINK-WIPE) |
| HIGH | Unguarded variable target |
| HIGH | Absolute literal outside the scan root |
| HIGH | `../` escape |
| MEDIUM | Relative literal containing `..` |
| MEDIUM | Glob target |
| LOW | Provably temp-rooted target, safe literal, or guarded variable (shown, does not block unless `--strict`) |

Guards testwipe recognizes: emptiness checks, resolve or canonical path followed by `is_relative_to`, `startsWith` or parent checks, and `test -n` / `[ -z ]` in shell. A guard that mentions the target variable downgrades the finding.

## Hook mode

`--hook` reads a Claude Code PreToolUse payload on stdin and scans the proposed `content`, `new_string` or `command` text. It exits 2 with the reason on stderr for CRITICAL or HIGH findings, and 0 otherwise.

```json
{
  "tool_name": "Write",
  "tool_input": {
    "file_path": "src/test/SandboxEscapeTest.kt",
    "content": "Files.createSymbolicLink(link, Path.of(\"/Users\"))\nlink.toFile().deleteRecursively()\n"
  }
}
```

```
echo '<payload above>' | python3 testwipe.py --hook
```

Register it as a PreToolUse hook for the `Write`, `Edit` and `Bash` tools in your Claude Code settings, with the command `python3 /path/to/testwipe.py --hook`.

## Limits

- Line-local static analysis. testwipe does not follow data flow across functions or files.
- Dynamic targets are flagged, not proven. A variable it cannot resolve is reported as unguarded, which can be a false positive.
- Guard recognition is heuristic and name-based. A guard that does not name the target variable may be missed, and a misleading name may count as a guard.
- One finding per line.
- Not a sandbox. It reads code and reports. It cannot stop a delete that is already running.

## Tests

```
python3 -m unittest discover -s tests -v
```

## License

MIT, see [LICENSE](LICENSE).
