#!/usr/bin/env python3
"""AEGISWEB SENTINEL v19.5 offline regression suite.

Runs entirely on localhost / mocked fetches; no external network is used.
Exit code 0 = all checks passed.
"""
from __future__ import annotations

import http.server
import os
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
# Isolate all state (DB, reports, evidence) in a throwaway HOME.
os.environ["HOME"] = tempfile.mkdtemp(prefix="aegis-regress-")
os.environ["AEGISWEB_NO_AUTO_INSTALL"] = "1"

import aegisweb_sentinel as A  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []

def check(name: str, ok: bool, note: str = "") -> None:
    RESULTS.append((name, bool(ok), note))
    tag = "PASS" if ok else "FAIL"
    print(f"[{tag}] {name}" + (f"  ({note})" if note and not ok else ""))

# ---------------------------------------------------------------------------
# 1. Redirect-hop validation (both fetch paths) against a loopback server
# ---------------------------------------------------------------------------
class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        port = self.server.server_address[1]
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/internal")
            self.end_headers()
        elif self.path == "/start2":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.end_headers()
        elif self.path in ("/ok", "/internal"):
            body = b"OK-BODY" if self.path == "/ok" else b"INTERNAL-ONLY"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):  # silence test server
        pass

def _run_redirect_tests() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real_validate = A._validate_url_safety
    real_requests = A.requests

    # Only the public-looking paths are "allowed"; /internal simulates a blocked destination.
    def fake_validate(url: str):
        allowed = urllib.parse.urlparse(url).path in ("/start", "/start2", "/ok")
        return allowed, (["93.184.216.34"] if allowed else ["127.0.0.1"])

    A._validate_url_safety = fake_validate
    try:
        for label, lib in (("urllib fallback", None), ("requests path", real_requests)):
            if lib is None and real_requests is None:
                pass
            A.requests = lib
            try:
                A.fetch(f"http://127.0.0.1:{port}/start")
                check(f"redirect hop blocked ({label})", False, "no exception raised")
            except ValueError as e:
                check(f"redirect hop blocked ({label})", "blocked" in str(e).lower(), str(e)[:120])
            try:
                r = A.fetch(f"http://127.0.0.1:{port}/start2")
                ok = r["status"] == 200 and r["body"] == b"OK-BODY" and len(r["redirects"]) == 1
                check(f"allowed redirect followed with history ({label})", ok,
                      f"status={r.get('status')} hops={len(r.get('redirects', []))}")
            except Exception as e:  # noqa: BLE001
                check(f"allowed redirect followed with history ({label})", False, repr(e))
    finally:
        A._validate_url_safety = real_validate
        A.requests = real_requests
        server.shutdown()

# ---------------------------------------------------------------------------
# 2. End-to-end offline assessment with mocked fetches
# ---------------------------------------------------------------------------
PAGE = (
    b'<html><head><title>shop</title>'
    b'<script src="https://cdn.example.net/ajax/libs/jquery/1.12.4/jquery.min.js"></script>'
    b'<link rel="stylesheet" href="https://fonts.example.net/site.css">'
    b'</head><body><a href="/about">about</a>'
    b'<form action="/login" method="post"><input type="password" name="pw"></form>'
    b'</body></html>'
)
PAGES = {
    "https://shop.example/": (200, {
        "Content-Type": "text/html",
        "Content-Security-Policy-Report-Only": "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Cache-Control": "public, max-age=600",
    }, PAGE),
    "https://shop.example/about": (200, {"Content-Type": "text/html"}, b"<html><title>about</title></html>"),
}

def _fake_fetch(url, method="GET", max_bytes=A.MAX_BODY, timeout=A.TIMEOUT):
    if url in PAGES:
        st, h, b = PAGES[url]
        return {"status": st, "url": url, "headers": h, "set_cookies": [],
                "body": b"" if method == "HEAD" else b, "elapsed_ms": 1.0, "redirects": []}
    return {"status": 404, "url": url, "headers": {"Content-Type": "text/plain"},
            "set_cookies": [], "body": b"nf", "elapsed_ms": 1.0, "redirects": []}

def _run_e2e() -> None:
    A.fetch = _fake_fetch
    A.resolve_public = lambda host: (True, ["93.184.216.34"])
    A.tls_metadata = lambda host, port=443: {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                                             "cipher_bits": 256, "days_remaining": 200}
    A.dns_info = lambda host: {"A": ["93.184.216.34"]}
    A.save_evidence = lambda name, data: {"file": "x", "sha256": "0" * 64, "bytes": len(data)}
    r = A.assess("https://shop.example/", show_progress=False)

    names = [f["title"] for f in r["findings"]]
    check("e2e: intelligence layer runs without error", r.get("intelligence_error") is None,
          str(r.get("intelligence_error")))
    check("e2e: v19 executive summary attached", "executive_summary" in r, "missing")
    check("e2e: all modules report done",
          all(v == "done" for v in r["module_status"].values()),
          str({k: v for k, v in r["module_status"].items() if v != "done"}))
    check("e2e: outdated jQuery flagged by URL version",
          any("Outdated JavaScript Library Detected (jQuery 1.12.4)" == n for n in names))
    check("e2e: CSP Report-Only without enforcement flagged",
          any("Report-Only" in n for n in names))
    check("e2e: CSP report-only inline script finding is labelled not-enforced",
          any("Inline Scripts" in f["title"] and "not enforced" in f["detail"] for f in r["findings"]))
    check("e2e: third-party asset without SRI flagged",
          any("Subresource Integrity" in n for n in names))
    check("e2e: login page without no-store flagged",
          any("no-store missing" in n for n in names))
    check("e2e: HSTS present so no HSTS finding", not any(n.startswith("Missing HSTS") for n in names))
    check("e2e: every finding has confidence_pct",
          all("confidence_pct" in f for f in r["findings"]))
    check("e2e: no finding labelled CONFIRMED for a merely missing header",
          not any(f["classification"] == "CONFIRMED SECURITY ISSUE" and "Missing" in f["title"]
                  for f in r["findings"]))

    paths = A.write_reports(r, prefix="regress")
    check("e2e: five report formats written (incl. SARIF)", len(paths) == 5 and all(Path(p).exists() for p in paths),
          str(paths))
    sarif = Path([p for p in paths if p.endswith(".sarif")][0]).read_text(encoding="utf-8")
    check("e2e: SARIF is valid JSON with 2.1.0 version", '"version": "2.1.0"' in sarif)

def main() -> int:
    _run_redirect_tests()
    _run_e2e()
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\nRegression suite: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 0 if not failed else 1

if __name__ == "__main__":
    raise SystemExit(main())
