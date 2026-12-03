# Changelog

## v19.5.0 — Accuracy & Coverage (2026-12-03)

### Fixed
- Intelligence maps failed on every scan (`'list' object has no attribute 'get'`)
  while module status said "done". Now runs; failures report as warnings.
- `enrich_result_v19` recursed into itself instead of calling the v18 layer. v19
  enrichment (executive summary, alerts, compliance mapping) now runs from `assess()`.
- urllib fallback fetch followed redirects without re-validating each hop.
- Cookie broad-domain check (`count(".") <= 1`) never fired for `.example.com`.
- `scan --json` stdout could be polluted by installer notices (now stderr).
- Package installation ran at import time (now from `main()`).
- Correlated API-exposure finding fired on HTTP 404 probes (now requires 200).
- Correlated findings used a non-standard label (now one of the six documented labels).

### Changed
- Missing security controls are `SECURITY MISCONFIGURATION`, not `CONFIRMED SECURITY ISSUE`.
- CSP analysis is directive-aware (fallback, nonce/hash, Report-Only).
- Secrets deduplicated by value fingerprint across HTML and JS.
- Self-test PASS lines are computed from checks rather than printed unconditionally.

### Added
- Dependency version intelligence (jQuery, Bootstrap, lodash, AngularJS).
- Subresource Integrity check; TLS validation-failure and weak-cipher checks.
- Cookie `__Host-` / `__Secure-` prefix requirement checks.
- Cache-Control check on password-bearing pages.
- CSP Report-Only detection.
- Extra secret formats (Slack, Stripe live, SendGrid, GitLab) and entropy filter.
- SARIF 2.1.0 export.
- `confidence_pct` on findings; `new_since_baseline` marking.
- Offline regression suite (`tests/regression_test.py`).

## v19.4.0 — Deep Passive Exposure Engine (2026-12-01)
- Professional cybersecurity dashboard; Full Comprehensive Exposure Scan
- Expanded sensitive-path and backup/source-map indicators
- Stronger classification labels for exposure-oriented findings

## v19.3.0 — Full Comprehensive Scan + Professional Dashboard (2026-11-30)
- Single Full Comprehensive Scan; professional terminal dashboard; error isolation

## v19.2.0 — Hardened Unified Defensive Intelligence (2026-11-30)
- Per-hop redirect safety validation, expanded history, baseline CLI, self-tests
