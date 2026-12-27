# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""JAVA1KIND Secret & Placeholder Scan Gate.

Offline pattern scan of workspace files for likely secrets, unfinished
placeholders, and risky configuration. Matched secret values are NEVER
printed or written to the report: findings carry file, line, rule id, and
a truncated SHA-256 fingerprint of the matched text only.

Standard library only. No network access, no token, no telemetry.
This is a lightweight pattern gate, not a replacement for dedicated
secret scanners (gitleaks, TruffleHog) or git-history scanning.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import sys
from pathlib import Path

VERSION = "1.0.0-rc.1"

SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github-fine-grained-token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]

GENERIC_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|private[_-]?key)
    \s*[:=]\s*
    (?:["']([^"'\s]{8,})["']|([A-Za-z0-9_\-./+=]{16,}))
    """
)

PLACEHOLDER_VALUE = re.compile(
    r"(?i)example|your[-_]|[-_]here|changeme|replace[-_]?me|placeholder|xxx+|\$\{|process\.env|os\.environ|getenv|redacted|dummy|sample|test[-_]?key"
)

PLACEHOLDER_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("todo-marker", re.compile(r"\b(?:TODO|FIXME|XXX|HACK)\b")),
    ("lorem-ipsum", re.compile(r"(?i)\blorem\s+ipsum\b")),
    ("your-value-here", re.compile(r"(?i)\byour-[a-z0-9-]*-here\b")),
    ("replace-me", re.compile(r"(?i)\b(?:replace[-_]?me|change[-_]?me|insert-[a-z0-9-]*-here)\b")),
    ("angle-placeholder", re.compile(r"<your[-_ ][a-z0-9\-_ ]+>", re.IGNORECASE)),
]

CONFIG_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("debug-enabled", re.compile(r"(?i)[\"']?debug[\"']?\s*[:=]\s*(?:true|True|1)\b")),
    ("tls-verify-disabled", re.compile(
        r"(?i)(?:verify\s*[:=]\s*false|rejectUnauthorized\s*[:=]\s*false"
        r"|InsecureSkipVerify\s*[:=]\s*true|ssl[._-]?verify\s*[:=]\s*false"
        r"|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0))"
    )),
    ("curl-insecure", re.compile(r"\bcurl\b[^\n]*\s(?:-k|--insecure)\b")),
]

ALL_RULE_IDS = (
    [rule for rule, _ in SECRET_RULES]
    + ["generic-secret-assignment"]
    + [rule for rule, _ in PLACEHOLDER_RULES]
    + [rule for rule, _ in CONFIG_RULES]
)


def split_list(raw: str) -> list[str]:
    return [part.strip() for part in raw.replace(",", "\n").splitlines() if part.strip()]


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def looks_high_entropy(value: str) -> bool:
    if len(value) < 12:
        return False
    classes = sum([
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ])
    return classes >= 3 or len(value) >= 24


def resolve_files(workspace: Path, patterns: list[str]) -> tuple[list[Path], list[str]]:
    violations: list[str] = []
    found: dict[str, Path] = {}
    root = workspace.resolve()
    for pattern in patterns:
        matches = glob.glob(pattern, root_dir=root, recursive=True)
        if not matches:
            violations.append(f"no files matched pattern: {pattern}")
            continue
        for match in matches:
            candidate = (root / match).resolve()
            if root != candidate and root not in candidate.parents:
                violations.append(f"path escapes workspace, refused: {match}")
                continue
            if candidate.is_file():
                found[candidate.relative_to(root).as_posix()] = candidate
    return [found[key] for key in sorted(found)], violations


def load_ignore_rules(workspace: Path, ignore_file: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Return (path globs to skip, (rule_id, path glob) suppressions)."""
    path_globs: list[str] = []
    suppressions: list[tuple[str, str]] = []
    candidate = (workspace / ignore_file).resolve() if ignore_file else None
    if candidate is None or not candidate.is_file():
        return path_globs, suppressions
    for line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line and line.split(":", 1)[0] in ALL_RULE_IDS:
            rule, pattern = line.split(":", 1)
            suppressions.append((rule.strip(), pattern.strip()))
        else:
            path_globs.append(line)
    return path_globs, suppressions


def scan_text(rel_path: str, text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []

    def add(category: str, rule: str, line_no: int, matched: str) -> None:
        findings.append({
            "category": category,
            "rule": rule,
            "file": rel_path,
            "line": line_no,
            "fingerprint": fingerprint(matched),
        })

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in SECRET_RULES:
            for match in pattern.finditer(line):
                add("secret", rule, line_no, match.group(0))
        for match in GENERIC_ASSIGNMENT.finditer(line):
            value = match.group(2) or match.group(3) or ""
            if value and not PLACEHOLDER_VALUE.search(value) and looks_high_entropy(value):
                add("secret", "generic-secret-assignment", line_no, value)
        for rule, pattern in PLACEHOLDER_RULES:
            for match in pattern.finditer(line):
                add("placeholder", rule, line_no, match.group(0))
        for rule, pattern in CONFIG_RULES:
            for match in pattern.finditer(line):
                add("config-risk", rule, line_no, match.group(0))
    return findings


def run(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    if not workspace.is_dir():
        print(f"::error::workspace is not a directory: {workspace}")
        return 2
    patterns = split_list(args.paths)
    if not patterns:
        print("::error::no paths supplied")
        return 2
    if args.fail_on not in ("secret", "any", "never"):
        print("::error::fail-on must be secret, any, or never")
        return 2

    allowlist = split_list(args.allowlist)
    allow_path_globs = [a for a in allowlist if a not in ALL_RULE_IDS]
    allow_rules = {a for a in allowlist if a in ALL_RULE_IDS}
    ignore_globs, suppressions = load_ignore_rules(workspace, args.ignore_file)
    skip_globs = allow_path_globs + ignore_globs

    files, violations = resolve_files(workspace, patterns)
    max_bytes = max(1, args.max_file_size_kb) * 1024
    findings: list[dict[str, object]] = []
    scanned = 0
    skipped = 0
    for path in files:
        rel = path.relative_to(workspace).as_posix()
        if any(fnmatch.fnmatch(rel, pattern) for pattern in skip_globs):
            skipped += 1
            continue
        try:
            if path.stat().st_size > max_bytes:
                skipped += 1
                continue
            raw = path.read_bytes()
        except OSError:
            skipped += 1
            continue
        if b"\x00" in raw[:8192]:
            skipped += 1
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            skipped += 1
            continue
        scanned += 1
        for finding in scan_text(rel, text):
            if finding["rule"] in allow_rules:
                continue
            if any(
                finding["rule"] == rule and fnmatch.fnmatch(rel, pattern)
                for rule, pattern in suppressions
            ):
                continue
            findings.append(finding)

    findings.sort(key=lambda f: (str(f["file"]), int(f["line"]), str(f["rule"])))
    counts = {
        "secret": sum(1 for f in findings if f["category"] == "secret"),
        "placeholder": sum(1 for f in findings if f["category"] == "placeholder"),
        "config-risk": sum(1 for f in findings if f["category"] == "config-risk"),
    }
    failed = bool(violations) or (
        (args.fail_on == "secret" and counts["secret"] > 0)
        or (args.fail_on == "any" and len(findings) > 0)
    )
    report = {
        "tool": "java1kind-secret-placeholder-scan-gate",
        "version": VERSION,
        "result": "fail" if failed else "pass",
        "fail_on": args.fail_on,
        "files_scanned": scanned,
        "files_skipped": skipped,
        "counts": counts,
        "violations": violations,
        "findings": findings,
        "note": "Matched values are never recorded; fingerprint is a truncated SHA-256.",
    }
    report_path = (workspace / args.report_output).resolve()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary_lines = [
        "## JAVA1KIND Secret & Placeholder Scan Gate",
        "",
        f"- Result: **{report['result']}** (fail-on: {args.fail_on})",
        f"- Files scanned: {scanned} (skipped: {skipped})",
        f"- Secrets: {counts['secret']} · Placeholders: {counts['placeholder']} "
        f"· Config risks: {counts['config-risk']}",
    ]
    if findings:
        summary_lines += ["", "| Category | Rule | File | Line | Fingerprint |",
                          "|---|---|---|---|---|"]
        for finding in findings[:50]:
            summary_lines.append(
                f"| {finding['category']} | {finding['rule']} | {finding['file']} "
                f"| {finding['line']} | `{finding['fingerprint']}` |"
            )
        if len(findings) > 50:
            summary_lines.append(f"\n…and {len(findings) - 50} more in the JSON report.")
    summary = "\n".join(summary_lines) + "\n"
    print(summary)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(summary)
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write(f"result={report['result']}\n")
            handle.write(f"secret-count={counts['secret']}\n")
            handle.write(f"placeholder-count={counts['placeholder']}\n")
            handle.write(f"config-risk-count={counts['config-risk']}\n")
            handle.write(f"report-path={args.report_output}\n")
    for violation in violations:
        print(f"::error::{violation}")
    return 1 if failed else 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="JAVA1KIND Secret & Placeholder Scan Gate")
    parser.add_argument("--workspace", default=os.environ.get("GITHUB_WORKSPACE", "."))
    parser.add_argument("--paths", required=True, help="Newline/comma separated file globs")
    parser.add_argument("--fail-on", default="secret", choices=["secret", "any", "never"])
    parser.add_argument("--max-file-size-kb", type=int, default=1024)
    parser.add_argument("--allowlist", default="",
                        help="Path globs to skip and/or rule IDs to suppress")
    parser.add_argument("--ignore-file", default=".java1kind-scan-ignore")
    parser.add_argument("--report-output", default="scan-report.json")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return run(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())

# Copyright © 2026 Devin B. Royal. All Rights Reserved.
