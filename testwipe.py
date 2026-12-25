#!/usr/bin/env python3
"""testwipe: recursive-delete audit for test and cleanup code.

Scans source files for calls that delete whole directory trees (shutil.rmtree,
fs.rmSync, os.RemoveAll, rm -rf, Remove-Item -Recurse, and friends) and
reports each one with the target expression it was given, so a reviewer can
spot cleanup code that could wipe the wrong directory (empty variable, "/",
home, a path built from an unchecked environment value).

Read-only: it never deletes, moves or writes anything under the scanned
paths. Standard library only.

Usage:
    python3 testwipe.py [paths ...]
"""

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

SEVERITIES = ("high", "medium", "low")


@dataclass
class Finding:
    severity: str  # high | medium | low
    rule: str      # short rule id, e.g. "unguarded-target"
    path: str      # file the sink was found in
    line: int      # 1-based line number
    sink: str      # sink name from SINK_PATTERNS
    target: str    # first argument text, trimmed
    reason: str    # why this call is risky
    fix: str       # suggested safer pattern


def _rx(pattern: str) -> "re.Pattern[str]":
    return re.compile(pattern, re.IGNORECASE)


# (name, compiled regex). Each regex matches the sink token; the argument
# text is whatever follows the match on the same line.
SINK_PATTERNS = [
    ("shutil.rmtree", re.compile(r"\bshutil\s*\.\s*rmtree\s*\(")),
    ("fs.rm", re.compile(r"\bfs(?:\s*\.\s*promises)?\s*\.\s*rm\s*\(")),
    ("fs.rmSync", re.compile(r"\bfs\s*\.\s*rmSync\s*\(")),
    ("deleteRecursively", re.compile(r"\.\s*deleteRecursively\s*\(")),
    ("os.RemoveAll", re.compile(r"\bos\s*\.\s*RemoveAll\s*\(")),
    ("remove_dir_all", re.compile(r"\bremove_dir_all\s*\(")),
    ("FileUtils.deleteDirectory",
     re.compile(r"\bFileUtils\s*\.\s*deleteDirectory\s*\(")),
    ("Directory.Delete", re.compile(r"\bDirectory\s*\.\s*Delete\s*\(")),
    ("FileUtils.rm_rf", re.compile(r"\bFileUtils\s*\.\s*rm_rf\s*\(")),
    ("FileUtils.remove_dir",
     re.compile(r"\bFileUtils\s*\.\s*remove_dir\s*\(")),
    # Shell forms: recursive flag may be bundled (-rf, -fr, -Rf) or long.
    ("rm -r", re.compile(
        r"\brm\s+(?:-[a-zA-Z]*\s+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b")),
    ("rd /s", _rx(r"\b(?:rd|rmdir)\s+(?:/[a-z]\s+)*?/s\b")),
    ("del /s", _rx(r"\b(?:del|erase)\s+(?:/[a-z]\s+)*?/s\b")),
    ("Remove-Item -Recurse",
     _rx(r"\bRemove-Item\b[^\n]*?-Recurse\b|\b(?:ri|rm|del)\b[^\n]*?-Recurse\b")),
]

# Flags and keywords that are not the target of a shell-style delete.
_SHELL_SINKS = {"rm -r", "rd /s", "del /s", "Remove-Item -Recurse"}
_SHELL_FLAG = re.compile(r"^(?:--|-{1,2}[A-Za-z][\w-]*|/[A-Za-z])$")


def _split_first_arg(text: str) -> str:
    """Return text up to the first top-level comma or closing paren."""
    depth = 0
    quote: Optional[str] = None
    out = []
    for ch in text:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
            out.append(ch)
        elif ch in "([{":
            depth += 1
            out.append(ch)
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
            out.append(ch)
        elif ch == "," and depth == 0:
            break
        else:
            out.append(ch)
    return "".join(out).strip()


def extract_target(line: str, sink_name: str) -> str:
    """Return the first argument text of the sink on this line, trimmed.

    Call-style sinks take the text after "(" up to the first top-level comma.
    Shell-style sinks take the first token after the command that is not a
    flag. Returns "" when no argument can be found on the line.
    """
    pattern = dict(SINK_PATTERNS).get(sink_name)
    if pattern is None:
        return ""
    m = pattern.search(line)
    if not m:
        return ""
    rest = line[m.end():]
    if sink_name not in _SHELL_SINKS:
        arg = _split_first_arg(rest)
        if arg:
            return arg
        # Receiver-style sink, e.g. root.deleteRecursively(): target is the
        # receiver expression before the dot.
        before = line[:m.start()].rstrip()
        recv = re.search(r"([A-Za-z_][\w.]*)\.?$", before)
        return recv.group(1).rstrip(".") if recv else ""
    # Shell: the match may stop at the flag, so skip remaining flags.
    for tok in re.split(r"\s+", rest.strip()):
        tok = tok.rstrip(";&|)")
        if not tok or _SHELL_FLAG.match(tok):
            continue
        return tok.strip("\"'")
    return ""


# ---------------------------------------------------------------------------
# Part 2: target provenance and severity scoring
# ---------------------------------------------------------------------------

SEVERITIES = ("critical",) + SEVERITIES

# Lowercase substrings that show a path is rooted in a temp location.
TEMP_MARKERS = (
    "tempfile", "mkdtemp", "mktemp", "temporarydirectory", "tmp_path",
    "tmpdir", "tempdir", "gettemppath", "createtemp", "mkdirtemp",
    "java.io.tmpdir", "os.tmpdir", "mktmpdir", "$env:temp", "%temp%",
    "/tmp/", "/var/tmp/", "/private/tmp/",
)

_HOME_CALLS = (
    r"os\.homedir\(\)|(?:pathlib\.)?Path\.home\(\)|os\.UserHomeDir\(\)"
    r"|System\.getProperty\(\s*[\"']user\.home[\"']\s*\)"
    r"|os\.path\.expanduser\(\s*[\"']~[\"']\s*\)|Dir\.home"
    r"|\$env:(?:USERPROFILE|HOME)|%USERPROFILE%|%HOMEPATH%|\$\{?HOME\}?|~"
)

# Whole-target match: filesystem root, home, or a top-level system directory.
HOME_ROOT_RE = re.compile(
    r"^(?:/|" + _HOME_CALLS + r"|/(?:home|Users)(?:/[^/\s]+)?"
    r"|/(?:root|etc|usr|var|bin|sbin|lib|lib64|opt|boot|sys|proc|dev|System"
    r"|Library|Applications|Volumes)"
    r"|[A-Za-z]:[\\/]*(?:Users(?:[\\/][^\\/\s]+)?|Windows"
    r"|Program Files(?: \(x86\))?)?)[\\/]*\*?$",
    re.IGNORECASE,
)

# Sources the caller controls: argv, environment, stdin, shell positionals.
INPUT_MARKERS = _rx(
    r"sys\.argv|process\.argv|os\.environ|os\.getenv|\bgetenv\s*\(|process\.env"
    r"|System\.getenv|os\.Args|os\.Getenv|\bENV\[|\bARGV\b|\binput\s*\("
    r"|\breadLine\s*\(|\bargs\s*\[|Environment\.GetEnvironmentVariable"
    r"|\$env:|\$\{?[1-9@*]|%[A-Za-z_]\w*%"
)

_NOISE = {
    "os", "sys", "Path", "Paths", "File", "join", "Join", "resolve", "str",
    "new", "String", "f", "r", "fmt", "Sprintf", "filepath", "get", "of",
    "environ", "getenv", "process", "env", "argv", "args", "input",
}
_CONTAIN = r"\b(?:is_relative_to|relative_to|startswith|HasPrefix|commonpath|commonprefix|relativize|parents?)\b"
_CANON = r"\b(?:resolve|realpath|abspath|getCanonical\w*|canonicalPath|EvalSymlinks|toRealPath|normalize)\b"


def has_guard(text_before: str, varname: str) -> bool:
    """Heuristic: does text before the sink check varname for empty or escape?"""
    v = r"(?<![\w])" + re.escape(varname) + r"(?![\w])"
    lines = text_before.splitlines()
    mention = [ln for ln in lines if re.search(v, ln)]
    if any(re.search(_CONTAIN, ln, re.I) for ln in mention):
        return True
    if (any(re.search(_CANON, ln, re.I) for ln in mention)
            and re.search(_CONTAIN, text_before, re.I)):
        return True
    empty = [
        r"\bnot\s+" + v, r"!\s*" + v, r"\bif\s*\(?\s*" + v + r"\s*\)?\s*[:{]",
        v + r"\s*(?:==|!=|===|!==)\s*(?:\"\"|''|None|null|nil)",
        r"\blen\(\s*" + v, v + r"\.(?:isEmpty|isBlank|is_empty|isNullOrEmpty)\b",
        r"\bstrings\.TrimSpace\(\s*" + v,
        r"\[\[?\s+-[zn]\s+\"?\$\{?" + v, r"\btest\s+-[zn]\s+\"?\$\{?" + v,
        r"\$\{" + v + r":\?", r"^\s*(?:assert|require|check|precondition)\b.*" + v,
    ]
    return any(re.search(p, text_before, re.M) for p in empty)


def assigned_from(text: str, varname: str) -> Optional[str]:
    """Return the RHS of the last simple one-line assignment to varname, else None."""
    rx = re.compile(
        r"^[ \t]*(?:(?:export|local|readonly|declare|const|let|var|val|final"
        r"|private|public|static)\s+)*(?:[\w<>\[\]?]+\s+)?\$?"
        + re.escape(varname) + r"\s*(?::=|=)(?!=)\s*(\S.*?)\s*;?\s*$", re.M)
    found = rx.findall(text)
    if not found:
        return None
    rhs = re.sub(r"\s+(?:#|//)\s.*$", "", found[-1]).strip().rstrip(";")
    if rhs.endswith(("(", "\\", ",", "+")) or rhs.count("(") != rhs.count(")"):
        return None
    return rhs or None


def _is_temp(s: str) -> bool:
    low = s.lower()
    return any(m in low for m in TEMP_MARKERS)


def _names(target: str) -> list:
    found = re.findall(r"\$\{?(\w+)", target) + re.findall(r"[A-Za-z_]\w*", target)
    out: list = []
    for n in found:
        if n not in _NOISE and n not in out:
            out.append(n)
    return out


def _is_literal(s: str, sink: str) -> bool:
    s = s.strip()
    if sink in _SHELL_SINKS:
        return not re.search(r"[\$`()%]", s)
    return bool(re.fullmatch(r"[rbu]?(?:\"[^\"$`{]*\"|'[^']*'|`[^`$]*`)", s))


def _literal_verdict(s: str) -> str:
    """absolute | unsafe (.., glob, cwd) | safe, for a quote-stripped literal."""
    if re.match(r"^(?:/|~|[A-Za-z]:[\\/])", s):
        return "absolute"
    if (re.search(r"(?:^|[\\/])\.\.(?:[\\/]|$)", s) or re.search(r"[*?\[]", s)
            or s.strip("/\\") in ("", ".")):
        return "unsafe"
    return "safe"


def _unquoted_positional(text: str) -> bool:
    q = None
    for i, c in enumerate(text):
        if q:
            if c == q:
                q = None
        elif c in "\"'":
            q = c
        elif c == "$" and re.match(r"\$(?:[1-9@*]|\{[1-9@*])", text[i:]):
            return True
    return False


def classify(target: str, sink: str, full_text: str, line_no: int):
    """Score one sink call. Returns (severity, rule, reason, fix)."""
    t = target.strip()
    bare = t.strip("\"'` ")
    lines = full_text.splitlines()
    line = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
    before = "\n".join(lines[:line_no])
    guard_fix = "resolve the path and require is_relative_to(root), and reject empty values, before deleting"
    if not bare:
        return ("medium", "unparsed-target", "no target found on the call line",
                "put the target on the call line or guard it explicitly")
    if sink in _SHELL_SINKS:
        m = dict(SINK_PATTERNS)[sink].search(line)
        if m and _unquoted_positional(line[m.end():]):
            return ("critical", "unquoted-positional",
                    "unquoted positional argument: an empty value vanishes and the delete hits another path",
                    'check it and quote it: [ -n "$1" ] || exit 2; rm -rf -- "$1"')
    if HOME_ROOT_RE.match(bare):
        return ("critical", "home-root-target",
                "target is the filesystem root, a home directory or a system directory",
                "delete a named subdirectory of a scratch or build root instead")
    esc = re.search(r"(?:^|[\\/\s\"'])\.\.(?:[\\/\s\"']|$)", t) is not None
    if _is_temp(bare) and not esc:
        return ("low", "temp-rooted", "target is rooted in a temp location",
                "keep it inside the managed temp directory")
    names = _names(t)
    rhs = [(n, assigned_from(before, n)) for n in names]
    rhs = [(n, r) for n, r in rhs if r]
    guarded = any(has_guard(before, n) for n in names)
    for n, r in rhs:
        if HOME_ROOT_RE.match(r.strip("\"'` ")):
            return ("critical", "home-root-target",
                    f"{n} is assigned {r}, a root, home or system directory",
                    "delete a named subdirectory of a scratch or build root instead")
    if INPUT_MARKERS.search(t) or any(INPUT_MARKERS.search(r) for _, r in rhs):
        if guarded:
            return ("low", "guarded-input", "input-derived target with a guard in view",
                    "keep the guard directly before the delete")
        return ("critical", "unguarded-input",
                "target comes from argv, environment, stdin or a positional with no guard in view",
                guard_fix)
    if _is_literal(t, sink):
        verdict = _literal_verdict(bare)
        if verdict == "absolute":
            return ("high", "absolute-literal", "absolute path literal outside the project",
                    "build the path from a temp or build root instead of hard coding it")
        if verdict == "unsafe":
            return ("medium", "wide-literal", "literal contains .., a glob, or names the working directory",
                    "name the exact subdirectory and avoid .. and wildcards")
        return ("low", "safe-literal", "relative literal inside the project",
                "no change needed")
    if esc:
        return ("high", "dotdot-escape", "target is built with a ../ segment that can leave its root", guard_fix)
    for n, r in rhs:
        rb = r.strip("\"'` ")
        if _is_temp(r) and ".." not in r:
            return ("low", "temp-derived", f"{n} is assigned a temp-rooted path",
                    "keep it inside the managed temp directory")
        if _is_literal(r, sink) and _literal_verdict(rb) == "safe":
            return ("low", "safe-literal-variable", f"{n} is assigned the safe literal {r}",
                    "no change needed")
    if guarded:
        return ("low", "guarded-target", "variable target with a guard in view",
                "keep the guard directly before the delete")
    return ("high", "unguarded-variable", "variable target with no emptiness or containment check in view",
            guard_fix)


# ---------------------------------------------------------------------------
# Part 3: symlink escalation, per-file scanning, directory walk
# ---------------------------------------------------------------------------

# Symlink creation in any of the supported languages and shells.
SYMLINK_RE = re.compile(
    r"\b(?:\w+\s*\.\s*)?\w*symlink\w*\s*\("                    # os.symlink, fs.symlinkSync, os.Symlink, Path.symlink_to
    r"|\bcreateSymbolicLink\s*\("                              # Files.createSymbolicLink
    r"|\bln\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*s[a-zA-Z]*\b"        # ln -s, ln -sf, ln -fs
    r"|\bNew-Item\b[^\n]*-ItemType\s+SymbolicLink\b"           # PowerShell
    r"|\bmklink\b",                                            # cmd.exe
    re.IGNORECASE,
)

SCAN_EXTENSIONS = (
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".kt", ".kts",
    ".java", ".groovy", ".scala", ".go", ".rs", ".rb", ".cs", ".sh", ".bash",
    ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
)

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
TEST_PATH_HINTS = ("test", "spec", "fixture", "script", "cleanup")

_RECURSIVE_TRUE = re.compile(r"\brecursive\s*:\s*true\b")
_SECOND_ARG_TRUE = re.compile(r"^(?:[^(),]|\([^()]*\))*,\s*true\s*\)", re.IGNORECASE)
_LINK_NOTE = "; this file also creates a symlink, so the delete may follow it"
_LINK_FIX = ("never delete through a link: remove the link itself (unlink), check "
             "is_symlink before descending, or delete a named subdirectory of a temp root")


def _is_comment_line(line: str) -> bool:
    return line.lstrip().startswith(("#", "//", "*", "/*"))


def _sink_applies(name: str, line: str, match: "re.Match[str]", lines: list, idx: int) -> bool:
    """Extra per-sink conditions: some sinks only delete trees when told to."""
    if name in ("fs.rm", "fs.rmSync"):
        return any(_RECURSIVE_TRUE.search(ln) for ln in lines[idx:idx + 3])
    if name == "Directory.Delete":
        return bool(_SECOND_ARG_TRUE.match(line[match.end():]))
    return True


def scan_text(text: str, relpath: str) -> "list[Finding]":
    """Scan one file's text and return a Finding per recursive-delete sink."""
    lines = text.splitlines()
    code = [ln for ln in lines if not _is_comment_line(ln)]
    has_symlink = any(SYMLINK_RE.search(ln) for ln in code)
    findings: "list[Finding]" = []
    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        for name, pattern in SINK_PATTERNS:
            m = pattern.search(line)
            if not m or not _sink_applies(name, line, m, lines, idx):
                continue
            target = extract_target(line, name)
            sev, rule, reason, fix = classify(target, name, text, idx + 1)
            if has_symlink and sev != "low":
                if sev == "critical":
                    reason += _LINK_NOTE
                else:
                    sev, rule, fix = "critical", "LINK-WIPE", _LINK_FIX
                    reason = ("symlink creation plus recursive delete in the same file: "
                              "the delete can follow the link and wipe its target "
                              "(Dec 2026 shape); was " + reason)
            findings.append(Finding(sev, rule, relpath, idx + 1, name, target, reason, fix))
            break  # one finding per line, first matching sink wins
    return findings


def _wanted_in_tests_only(rel: Path, root_name: str) -> bool:
    parts = [root_name] + [p.lower() for p in rel.parts]
    return any(h in part for part in parts for h in TEST_PATH_HINTS)


def scan_path(root, tests_only: bool = False, allow=()) -> "tuple[list[Finding], int]":
    """Walk root (a directory or one file) and return (findings, files_scanned).

    allow holds regex patterns matched with re.search against "path:line:target";
    matching findings are dropped.
    """
    root = Path(root)
    allow_res = [re.compile(p) for p in allow]
    findings: "list[Finding]" = []
    scanned = 0
    if root.is_dir():
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                candidates.append(Path(dirpath) / fn)
        base, root_name = root, root.name.lower()
    else:
        candidates = [root]
        base, root_name = root.parent, ""
    for fp in candidates:
        if fp.suffix.lower() not in SCAN_EXTENSIONS or fp.is_symlink():
            continue
        rel = fp.relative_to(base)
        if tests_only and not _wanted_in_tests_only(rel, root_name):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scanned += 1
        for f in scan_text(text, rel.as_posix()):
            key = f"{f.path}:{f.line}:{f.target}"
            if any(a.search(key) for a in allow_res):
                continue
            findings.append(f)
    return findings, scanned


# ---------------------------------------------------------------------------
# Part 4: report rendering, verdict, command line and PreToolUse hook
# ---------------------------------------------------------------------------

_SEV_RANK = {sev: i for i, sev in enumerate(SEVERITIES)}
_BLOCKING = ("critical", "high")
_HOOK_FIELDS = ("content", "new_string", "command")


def verdict(findings) -> str:
    """BLOCK on critical/high, WARN on medium, CLEAN when only low or none."""
    if any(f.severity in _BLOCKING for f in findings):
        return "BLOCK"
    return "WARN" if any(f.severity == "medium" for f in findings) else "CLEAN"


def _counts(findings) -> dict:
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _sort_key(f: Finding):
    return (_SEV_RANK.get(f.severity, len(SEVERITIES)), f.path, f.line)


def render(findings, files_scanned: int, root_label: str) -> str:
    """Return the plain-text report for one scan."""
    out = [f"testwipe: {files_scanned} file(s) scanned under {root_label}"]
    for f in sorted(findings, key=_sort_key):
        out.append("")
        out.append(f"{f.severity.upper()} {f.rule} {f.path}:{f.line} {f.sink} {f.target}")
        out.append(f"    {f.reason}")
        out.append(f"    fix: {f.fix}")
    counts = _counts(findings)
    out.append("")
    out.append(
        f"{len(findings)} finding(s): "
        + ", ".join(f"{counts[sev]} {sev}" for sev in SEVERITIES)
    )
    out.append(f"VERDICT {verdict(findings)}")
    return "\n".join(out)


def _run_hook(stdin) -> int:
    """PreToolUse hook: exit 2 with a reason on stderr for critical or high findings."""
    try:
        data = json.loads(stdin.read())
    except ValueError:
        return 0
    tool_input = data.get("tool_input") if isinstance(data, dict) else None
    if not isinstance(tool_input, dict):
        return 0
    file_path = tool_input.get("file_path")
    label = file_path if isinstance(file_path, str) and file_path else "<command>"
    blocking = []
    for key in _HOOK_FIELDS:
        text = tool_input.get(key)
        if isinstance(text, str) and text:
            blocking += [f for f in scan_text(text, label) if f.severity in _BLOCKING]
    if not blocking:
        return 0
    print("testwipe: blocked, proposed code deletes a directory tree unsafely", file=sys.stderr)
    for f in sorted(blocking, key=_sort_key):
        print(f"{f.severity.upper()} {f.rule} {f.path}:{f.line} {f.sink} {f.target}",
              file=sys.stderr)
        print(f"    {f.reason}", file=sys.stderr)
        print(f"    fix: {f.fix}", file=sys.stderr)
    return 2


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="testwipe",
        description="Audit test and cleanup code for unsafe recursive deletes.",
    )
    p.add_argument("path", nargs="?", default=".",
                   help="file or directory to scan (default: .)")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--quiet", action="store_true", help="print only the VERDICT line")
    p.add_argument("--strict", action="store_true",
                   help="exit 1 on any finding, not only BLOCK")
    p.add_argument("--tests-only", action="store_true",
                   help="scan only paths that look like tests, scripts or cleanup code")
    p.add_argument("--allow", action="append", default=[], metavar="PATTERN",
                   help="regex matched against path:line:target; matches are dropped (repeatable)")
    p.add_argument("--hook", action="store_true",
                   help="read a Claude Code PreToolUse JSON payload on stdin")
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    if args.hook:
        return _run_hook(sys.stdin)
    root = Path(args.path)
    if not root.exists():
        print(f"testwipe: error: path not found: {args.path}", file=sys.stderr)
        return 2
    try:
        findings, scanned = scan_path(root, tests_only=args.tests_only, allow=args.allow)
    except re.error as exc:
        print(f"testwipe: error: bad --allow pattern: {exc}", file=sys.stderr)
        return 2
    result = verdict(findings)
    if args.json:
        print(json.dumps({
            "verdict": result,
            "files_scanned": scanned,
            "counts": _counts(findings),
            "findings": [asdict(f) for f in sorted(findings, key=_sort_key)],
        }, indent=2))
    elif args.quiet:
        print(f"VERDICT {result}")
    else:
        print(render(findings, scanned, args.path))
    return 1 if result == "BLOCK" or (args.strict and findings) else 0


if __name__ == "__main__":
    sys.exit(main())
