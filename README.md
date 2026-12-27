# JAVA1KIND Secret & Placeholder Scan Gate

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.

## Proprietary source snapshot

This repository contains proprietary JAVA1KIND™ source code created by Devin B. Royal. Publication of this source does not grant a licence to use, copy, modify, distribute, or create derivative works, except where a separate licence file in this repository expressly grants those rights.

Repository visibility at publication: **public**.

### Included source components

- `.` — source component `github-marketplace-campaign/actions/secret-placeholder-scan-gate` (16 files)

Runtime state, credentials, private keys, environment files, dependency directories, databases, logs, backups, and generated build caches were excluded from this snapshot.

---

## Project README

# JAVA1KIND Secret & Placeholder Scan Gate

**Catch leaked secrets, unfinished placeholders, and risky config before merge — offline, with no account and no token.**

A GitHub Action that pattern-scans workspace files for likely secrets
(private-key blocks, AWS access key IDs, GitHub/Slack token formats, and
generic high-entropy secret assignments), placeholders (TODO/FIXME markers,
lorem ipsum, `your-*-here`, replace-me), and config risks (`debug=true`,
TLS verification disabled, `curl -k`). Matched secret values are **never
printed** — findings carry file, line, rule ID, and a truncated SHA-256
fingerprint only.

Part of the JAVA1KIND™ enterprise technology ecosystem —
[java1kind.xyz](https://java1kind.xyz). This Action is free. Enterprise
evaluation, licensing, and support pathways are at java1kind.xyz.

> Status: release candidate v1.0.0-rc.1. Not yet published to GitHub
> Marketplace. Licensed under Apache-2.0 (approved 2026-12-27; see `LICENSE` and `NOTICE`). Publisher repository pending JAVA1KIND organization creation.

## Installation & usage

```yaml
name: Scan gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: <publisher>/java1kind-secret-placeholder-scan-gate@v1
        with:
          paths: |
            src/**
            config/**
          fail-on: secret
```

`<publisher>` is finalized at Marketplace publication.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `paths` | yes | — | Newline/comma separated file globs to scan |
| `fail-on` | no | `secret` | `secret`, `any`, or `never` (report only) |
| `max-file-size-kb` | no | `1024` | Skip larger files (binary files are always skipped) |
| `allowlist` | no | `""` | Path globs to skip and/or rule IDs to suppress |
| `ignore-file` | no | `.java1kind-scan-ignore` | Ignore file: path globs, or `rule-id:path-glob` lines |
| `report-output` | no | `scan-report.json` | JSON report path |

Outputs: `result`, `secret-count`, `placeholder-count`, `config-risk-count`,
`report-path`.

## Honest limits

- Pattern scan only — **not** a replacement for gitleaks, TruffleHog, or
  git-history scanning. False positives and false negatives are possible.
- Scans working-tree files you point it at; it does not scan commit
  history, issues, or artifacts.
- A clean result is evidence of a scan, not a guarantee that no secret
  exists. Rotate any credential that was ever committed.
- Lineage: scanning slices of the live JAVA1KIND AI Code Repair & Security
  Toolkit and AI Project-to-Production Toolkit surfaces, rebuilt fresh as
  a small auditable core. No certification; no independent audit.

## Local test

No Docker required:

```bash
python3 -m unittest discover -s tests -v
python3 src/scan.py --workspace . --paths "src/**" --fail-on any
```

## Support & enterprise

- Website: https://java1kind.xyz · Portfolio: https://java1kind.org
- Enterprise evaluation, licensing, OEM and support inquiries: via
  java1kind.xyz (inquiry pathway to be linked at publication).

Copyright © 2026 Devin B. Royal. All Rights Reserved.

---

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.
