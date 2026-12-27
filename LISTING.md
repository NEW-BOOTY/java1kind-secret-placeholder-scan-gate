# Marketplace Listing Draft — JAVA1KIND Secret & Placeholder Scan Gate

**Status:** Draft, unpublished. Publisher/repo TBD pending JAVA1KIND
organization decision. Categories: Security / Code quality (confirm in
release UI). Branding: Feather icon `eye-off`, colour `yellow`.

**Tagline:** Catch leaked secrets and unfinished placeholders before merge —
offline, no account, no token, values never printed.

**Short description:** Pattern-scans workspace files for likely secrets,
TODO/lorem/placeholder leftovers, and risky config (debug on, TLS verify
off). Redacted findings with fingerprints only; JSON report + job summary.

**Problem:** Secrets and placeholder content slip into releases because
heavyweight scanners need accounts, tokens, or history access, and teams
skip them on private repos. This gate is a small auditable check that runs
anywhere, including private repositories without GHAS.

**Actual capabilities:** private-key/AWS/GitHub/Slack token patterns;
generic high-entropy secret-assignment detection with placeholder-value
exclusions; placeholder and config-risk rules; allowlist and ignore-file
suppression; binary/oversize skip; fail thresholds (`secret`/`any`/`never`).

**Honest limits:** pattern scan, not a gitleaks/TruffleHog replacement; no
history scanning; false positives/negatives possible; no certification or
independent audit. Lineage: JAVA1KIND AI Code Repair & Security Toolkit /
AI Project-to-Production Toolkit scanning surfaces, rebuilt fresh.

**Permissions:** `contents: read` only. No secrets, no network egress, no
telemetry. Matched values are never logged or reported.

**Install:** `uses: <publisher>/java1kind-secret-placeholder-scan-gate@v1`
with `paths` (see README for full inputs/outputs and examples).

**Support / enterprise:** https://java1kind.xyz (evaluation, licensing,
support pathways). Portfolio: https://java1kind.org

**Keywords:** secret scanning, placeholder detection, CI security gate,
credential leak, TODO check, config audit, GitHub Actions security.

Copyright © 2026 Devin B. Royal. All Rights Reserved.
