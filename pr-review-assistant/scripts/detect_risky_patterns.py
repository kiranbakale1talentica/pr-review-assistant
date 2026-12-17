#!/usr/bin/env python3
"""Scan a unified diff for risky code patterns in added lines.

Deterministic first pass for the pr-review-assistant skill. Only lines added
by the diff are scanned, so findings always point at code the PR introduces.

Usage:
    python detect_risky_patterns.py pr.diff
    git diff main...HEAD | python detect_risky_patterns.py -
    python detect_risky_patterns.py pr.diff --format json
    python detect_risky_patterns.py pr.diff --list-added   # numbered added lines

Exit codes: 0 = scan completed (with or without findings), 2 = input error.
Requires Python 3.9+ and the standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator, Optional

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str  # critical | warning | suggestion
    category: str  # security | performance | maintainability
    pattern: re.Pattern
    why: str


_SECRET_NAME = (
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
    r"|auth[_-]?key|client[_-]?secret|private[_-]?key|credentials?)"
)

RULES: list[Rule] = [
    Rule(
        "dynamic-code-execution",
        "critical",
        "security",
        re.compile(r"(?<![\w.])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|"
                   r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]"),
        "Executing strings as code lets attacker-controlled input run "
        "arbitrary code.",
    ),
    Rule(
        "hardcoded-secret",
        "critical",
        "security",
        re.compile(
            r"(?i)[\w.-]*" + _SECRET_NAME + r"[\w.-]*[\"']?\s*(?::|=|:=)\s*"
            r"[\"'`](?P<value>[^\"'`\s]{4,})[\"'`]"
        ),
        "Secrets in source end up in git history, logs and builds; anyone "
        "with repo or bundle access can use them. Rotate and load from "
        "environment or a secret store.",
    ),
    Rule(
        "known-secret-format",
        "critical",
        "security",
        re.compile(
            r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|"
            r"\bsk-[A-Za-z0-9_-]{16,}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}\b|"
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        ),
        "Matches a known credential format (cloud key, token or private "
        "key). Treat as leaked: rotate it.",
    ),
    Rule(
        "credentials-in-url",
        "critical",
        "security",
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@\"'`]+:[^@\s\"'`/]+@"),
        "A connection string with an embedded password leaks the "
        "credential wherever the string is stored or logged.",
    ),
    Rule(
        "raw-sql",
        "warning",
        "security",
        re.compile(
            r"(?i)[\"'`]\s*(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set"
            r"|delete\s+from)\b"
        ),
        "Raw SQL bypasses the ORM's escaping. Confirm every value is bound "
        "as a parameter, never concatenated.",
    ),
    Rule(
        "blocking-sleep",
        "warning",
        "performance",
        re.compile(
            r"\bThread\.sleep\s*\(|\btime\.sleep\s*\(|"
            r"\bstd::this_thread::sleep_for\s*\(|\bTask\.Delay\([^)]*\)\.Wait\s*\(|"
            r"(?<![\w.])usleep\s*\(|(?<![\w.:])sleep\s*\(\s*\d"
        ),
        "A blocking sleep holds a thread or worker; on a request path it "
        "adds latency to every call and cuts throughput under load.",
    ),
    Rule(
        "shell-injection-risk",
        "warning",
        "security",
        re.compile(r"\bshell\s*=\s*True\b|\bos\.system\s*\(|\bos\.popen\s*\(|"
                   r"\bRuntime\.getRuntime\(\)\.exec\s*\(|\bchild_process\.exec\s*\("),
        "Running commands through a shell lets crafted input inject extra "
        "commands. Pass an argument list without a shell.",
    ),
    Rule(
        "unsafe-deserialization",
        "warning",
        "security",
        re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)|"
                   r"\bObjectInputStream\s*\(|\bmarshal\.loads?\s*\("),
        "Deserializing untrusted data with these APIs can execute code.",
    ),
    Rule(
        "tls-verification-disabled",
        "warning",
        "security",
        re.compile(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|"
                   r"InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED"),
        "Disabling TLS verification allows man-in-the-middle attacks.",
    ),
    Rule(
        "unsafe-html-injection",
        "warning",
        "security",
        re.compile(r"\.innerHTML\s*=|\bdangerouslySetInnerHTML\b|"
                   r"\bdocument\.write\s*\(|\bv-html\b"),
        "Inserting unescaped HTML enables cross-site scripting if any part "
        "comes from user input.",
    ),
    Rule(
        "fixme-hack",
        "warning",
        "maintainability",
        re.compile(r"(?:#|//|/\*|\*|<!--|--)\s*.*\b(?:FIXME|HACK|XXX)\b"),
        "FIXME/HACK marks code the author knows is broken or unsafe; it "
        "should not ship without a tracked follow-up.",
    ),
    Rule(
        "todo",
        "suggestion",
        "maintainability",
        re.compile(r"(?:#|//|/\*|\*|<!--|--)\s*.*\bTODO\b"),
        "TODOs merged without a ticket tend to stay forever. Link an issue "
        "or finish the work.",
    ),
]

# A raw-sql line that also builds the string from values is upgraded to this.
SQL_BUILDING = Rule(
    "sql-string-building",
    "critical",
    "security",
    re.compile(r"[\"'`]\s*\+|\+\s*[\"'`]|\$\{|\bf[\"']|[\"']\s*%\s*[\w(]|"
               r"\.format\s*\(|\bString\.format\s*\(|\bsprintf\s*\("),
    "SQL built by concatenating or interpolating values is open to SQL "
    "injection. Use parameterized queries / bound parameters.",
)

# Values that are obviously placeholders, not real secrets.
_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|changeme|change_me|example|placeholder|dummy|redacted"
    r"|your[_-].*|<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|null|none|undefined|true|false)$"
)

# Files that are noise for a code review. Reported as skipped, not scanned.
_SKIP_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock",
    "uv.lock", "bun.lockb", "packages.lock.json",
}
_SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".snap", ".svg", ".lock")

_TEST_PATH = re.compile(r"(?i)(^|/)(tests?|__tests__|spec|testdata|fixtures?)/|"
                        r"[._-](test|spec)\.[a-z]+$|(^|/)test_[^/]+$")
_DOC_SUFFIXES = (".md", ".mdx", ".rst", ".txt", ".adoc")
# Agent/skill tooling often contains detection patterns as plain strings.
_TOOLING_PATH = re.compile(r"(^|/)(\.claude|\.agents|\.cursor|\.codex)/")

# ---------------------------------------------------------------------------
# Diff parsing
# ---------------------------------------------------------------------------

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class AddedLine:
    path: str
    line_no: int
    text: str


def read_diff(source: str) -> str:
    """Read a diff from a path or '-' (stdin). Handles UTF-8, BOMs and UTF-16
    (PowerShell 5.1 '>' redirection writes UTF-16)."""
    data = sys.stdin.buffer.read() if source == "-" else Path(source).read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


def iter_added_lines(diff: str) -> Iterator[AddedLine]:
    """Yield added lines with their line number in the new file.

    Hunk line counts decide what is content, so an added line whose text
    starts with "++ " or "-- " is never mistaken for a file header.
    """
    path: Optional[str] = None
    new_line = 0
    old_left = new_left = 0  # lines still expected in the current hunk
    for raw in diff.splitlines():
        if old_left <= 0 and new_left <= 0:
            if raw.startswith("+++ "):
                target = raw[4:].strip().split("\t")[0]
                path = None if target == "/dev/null" else re.sub(r"^b/", "", target)
                continue
            m = _HUNK.match(raw)
            if m:
                old_left = int(m.group(2)) if m.group(2) is not None else 1
                new_line = int(m.group(3))
                new_left = int(m.group(4)) if m.group(4) is not None else 1
            continue  # "diff --git", "---", "index" and other metadata
        if raw.startswith("+"):
            if path is not None:
                yield AddedLine(path, new_line, raw[1:])
            new_line += 1
            new_left -= 1
        elif raw.startswith("-"):
            old_left -= 1
        elif raw.startswith("\\"):
            pass  # "\ No newline at end of file"
        else:  # context line (a leading space, or empty if trimmed)
            new_line += 1
            old_left -= 1
            new_left -= 1


def should_skip(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name in _SKIP_NAMES or name.endswith(_SKIP_SUFFIXES)


def file_context(path: str) -> str:
    if path.lower().endswith(_DOC_SUFFIXES):
        return "docs"
    if _TOOLING_PATH.search(path):
        return "agent-tooling"
    if _TEST_PATH.search(path):
        return "test"
    return "code"


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    file: str
    line: int
    context: str
    snippet: str
    why: str


def mask(text: str, start: int, end: int) -> str:
    """Hide most of a secret so the report does not re-leak it."""
    secret = text[start:end]
    visible = secret[:3] if len(secret) > 6 else ""
    return text[:start] + visible + "****" + text[end:]


def scan_line(line: AddedLine) -> list[Finding]:
    findings: list[Finding] = []
    text = line.text
    for rule in RULES:
        m = rule.pattern.search(text)
        if not m:
            continue
        snippet = text
        if rule.id == "hardcoded-secret":
            value = m.group("value")
            if _PLACEHOLDER.match(value):
                continue
            snippet = mask(text, m.start("value"), m.end("value"))
        elif rule.id in ("known-secret-format", "credentials-in-url"):
            snippet = mask(text, m.start(), m.end())
        elif rule.id == "raw-sql" and SQL_BUILDING.pattern.search(text):
            rule = SQL_BUILDING
        findings.append(Finding(
            rule=rule.id, severity=rule.severity, category=rule.category,
            file=line.path, line=line.line_no, context=file_context(line.path),
            snippet=snippet.strip()[:200], why=rule.why,
        ))
    # A TODO line that is also FIXME/HACK is reported once, as the stronger rule.
    rules_hit = {f.rule for f in findings}
    if "fixme-hack" in rules_hit:
        findings = [f for f in findings if f.rule != "todo"]
    # A secret already caught by its known format needs no generic duplicate.
    if "known-secret-format" in rules_hit:
        findings = [f for f in findings if f.rule != "hardcoded-secret"]
    return findings


def scan(diff: str, include_all: bool) -> tuple[list[Finding], list[str], int]:
    findings: list[Finding] = []
    skipped: set[str] = set()
    scanned: set[str] = set()
    for line in iter_added_lines(diff):
        if not include_all and should_skip(line.path):
            skipped.add(line.path)
            continue
        scanned.add(line.path)
        findings.extend(scan_line(line))
    order = {"critical": 0, "warning": 1, "suggestion": 2}
    findings.sort(key=lambda f: (order[f.severity], f.file, f.line))
    return findings, sorted(skipped), len(scanned)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def render_text(findings: list[Finding], skipped: list[str], scanned: int,
                limit: int) -> str:
    counts = {s: sum(f.severity == s for f in findings)
              for s in ("critical", "warning", "suggestion")}
    out = [
        f"Scanned {scanned} file(s). Findings: {counts['critical']} critical, "
        f"{counts['warning']} warning, {counts['suggestion']} suggestion.",
        "These are pattern matches, not verdicts: confirm each against the code.",
        "",
    ]
    for f in findings[:limit]:
        ctx = "" if f.context == "code" else f" [{f.context}]"
        out.append(f"{f.severity.upper():<10} {f.rule:<26} {f.file}:{f.line}{ctx}")
        out.append(f"    {f.snippet}")
        out.append(f"    why: {f.why}")
    if len(findings) > limit:
        out.append(f"... {len(findings) - limit} more finding(s) not shown "
                   f"(raise --max-findings).")
    if skipped:
        out += ["", "Skipped (lockfiles/generated, not scanned):"]
        out += [f"    {p}" for p in skipped]
    return "\n".join(out)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan added lines of a unified diff for risky patterns.")
    parser.add_argument("diff", help="Path to a unified diff file, or - for stdin.")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--max-findings", type=int, default=200,
                        help="Max findings shown in text output (default 200).")
    parser.add_argument("--include-all", action="store_true",
                        help="Also scan lockfiles and generated files.")
    parser.add_argument("--list-added", action="store_true",
                        help="Print every added line as file:line: text "
                             "(skipped files excluded) instead of scanning.")
    args = parser.parse_args(argv)

    try:
        diff = read_diff(args.diff)
    except OSError as exc:
        print(f"error: cannot read diff: {exc}", file=sys.stderr)
        return 2
    if "@@" not in diff:
        print("error: input does not look like a unified diff (no @@ hunks).",
              file=sys.stderr)
        return 2

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if args.list_added:
        for line in iter_added_lines(diff):
            if args.include_all or not should_skip(line.path):
                print(f"{line.path}:{line.line_no}: {line.text}")
        return 0

    findings, skipped, scanned = scan(diff, args.include_all)

    if args.format == "json":
        print(json.dumps({
            "files_scanned": scanned,
            "skipped_files": skipped,
            "findings": [asdict(f) for f in findings],
        }, indent=2))
    else:
        print(render_text(findings, skipped, scanned, args.max_findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
