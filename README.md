# AEGISWEB SENTINEL v19.5.0

**Defensive Web Security Intelligence Platform**

Passive • Low-Impact • Authorized-Only • Deep Passive Exposure Engine

## Overview

AEGISWEB SENTINEL performs authorized, **passive** web surface analysis. It detects
security control gaps, misconfigurations, and exposure indicators that enlarge a
site's attack surface. It never sends payloads and never attempts exploitation.

v19.5.0 is a correctness and coverage release. It fixes silent failures in the
intelligence layer and adds more precise detection checks.

## What changed in v19.5.0

**Fixed**
- The intelligence maps (correlated risks, control map, attack-surface map) failed
  on every scan with `'list' object has no attribute 'get'`, while the module
  status still reported "done". They now run; a failure is reported as a warning.
- The v19 enrichment layer called itself instead of the v18 layer. The v19
  executive summary, alerts, and compliance mapping now run from `assess()`.
- The fallback HTTP path (used when `requests` is unavailable) followed redirects
  without re-validating each hop. Every hop is now checked against the public-only
  policy, matching the claim in the manifest.
- The cookie broad-domain check never fired for `.example.com`. Fixed.
- Stdout stays machine-readable with `scan --json`: the optional-library installer
  notice goes to stderr.
- Package installation no longer runs at import time; it runs from `main()`.

**Accuracy**
- Missing security controls are classified `SECURITY MISCONFIGURATION`, not
  `CONFIRMED SECURITY ISSUE`. Confirmed is reserved for facts observed directly
  (cleartext transport, expired or invalid certificate, deprecated TLS, weak cipher).
- CSP analysis is directive-aware: it follows `script-src` → `default-src` fallback,
  ignores `'unsafe-inline'` when a nonce or hash is present, and labels
  `Content-Security-Policy-Report-Only` findings as not enforced.
- X-Frame-Options is not reported missing when CSP `frame-ancestors` is present.
  HSTS is only checked on HTTPS targets.
- Secret detection deduplicates by value fingerprint, so one secret reached from
  HTML and inline JS counts once. Generic credential assignments pass an entropy
  filter. Slack, Stripe live, SendGrid and GitLab token formats are detected.
- API-documentation correlation requires a successful (HTTP 200) response.
- Every finding carries `confidence_pct` (numeric, derived from confidence level).

**Added**
- Dependency intelligence: version-based indicators for jQuery, Bootstrap, lodash
  and AngularJS, with references to the advisories behind each threshold.
- Subresource Integrity check for cross-origin scripts and stylesheets.
- TLS validation-failure detection (distinct from unreachable hosts) and weak-cipher
  detection.
- Cookie `__Host-` / `__Secure-` prefix requirement checks.
- Cache-Control check on pages that contain a password field.
- CSP Report-Only detection when no enforcing policy is present.
- SARIF 2.1.0 export (`*.sarif`) alongside JSON, CSV, Markdown and HTML.
- `new_since_baseline` marking on findings; new high/critical findings produce alerts.
- Case-insensitive header lookup (HTTP/2 clients receive lowercase header names).

## Installation (Kali / Debian)

```bash
chmod +x install_aegisweb_v19.sh
./install_aegisweb_v19.sh
aegisweb test
```

## Usage

```bash
aegisweb                        # Professional dashboard → Full Comprehensive Exposure Scan
aegisweb scan https://example.com
aegisweb scan https://example.com --json
aegisweb source-audit ./path
aegisweb baseline create https://example.com
aegisweb baseline compare https://example.com
aegisweb test                   # built-in self-test (40 checks)
aegisweb manifest
```

Offline regression suite (no network required):

```bash
python3 tests/regression_test.py   # 17 checks
bash tests/smoke_test.sh           # compile + self-test + regression + installer syntax
```

## Security Model (unchanged)

- Public targets only (private, loopback, link-local and reserved addresses blocked),
  checked on every redirect hop.
- GET/HEAD only. No payloads, no exploitation, no brute force, no auth bypass.
- Automatic redaction of secrets in evidence and reports.
- Bounded crawl, timeouts, size limits.
- Module failure does not abort the assessment; module status reflects it.

## Known limitations

- Public-address validation is performed before connection. A DNS record that changes
  between validation and connection (DNS rebinding) is not fully prevented.
- Dependency detection is version-based and does not replace a software composition
  analysis tool. Verify findings against current advisories.
- The entropy filter can miss low-entropy credentials.
- Static checks cannot prove exploitability; findings are indicators for manual review.

## Disclaimer

Authorized defensive use only. Obtain written permission before assessing any target.
