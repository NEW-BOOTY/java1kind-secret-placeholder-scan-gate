# Security Policy — JAVA1KIND Secret & Placeholder Scan Gate

## Design commitments

- Standard-library Python 3 only; no third-party dependencies.
- Zero network calls; no telemetry; no account or token required.
- **Matched secret values are never printed, logged, or written to the
  report.** Findings contain file, line, rule ID, and a truncated SHA-256
  fingerprint of the matched text.
- Reads only files inside the workflow workspace; paths that resolve
  outside it are refused. Binary and oversize files are skipped.
- Recommended workflow permission: `contents: read` only.

## Honest limits

- Pattern-based detection: false positives and false negatives occur.
  Not a replacement for dedicated secret scanners or history scanning.
- If this gate finds a real credential, treat it as compromised:
  rotate/revoke it; removing it from the file is not sufficient.
- No independent security audit has been performed on this release
  candidate.

## Reporting

Report suspected vulnerabilities via https://java1kind.xyz. Never include
a real secret value in a report.

Copyright © 2026 Devin B. Royal. All Rights Reserved.
