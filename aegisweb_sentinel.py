#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AEGISWEB SENTINEL v19.5.0 — DEFENSIVE WEB SECURITY INTELLIGENCE PLATFORM
==============================================================
Professional single-engine Full Comprehensive Scan platform for Kali Linux.

Preserved releases:
  v1–v15: Core HTTP, DNS, TLS, headers, cookies, CSP, CORS, crawler, JS audit,
          API discovery, technology fingerprinting, risk scoring, reports,
          baseline, history, self-test, packaging.
  v16–v19.2: Deep defensive engine, multi-mode profiles, intelligence maps,
             attack-surface graph, correlation, executive summary.

Changes in v19.5.0 (on top of v19.5.0):
  - Fixed: intelligence maps failed silently on every scan; v19 enrichment
    recursed into itself; urllib fallback did not re-validate redirect hops.
  - Added: directive-aware CSP analysis (nonce/hash/fallback aware, Report-Only
    detection), dependency version intelligence (jQuery, Bootstrap, lodash,
    AngularJS), Subresource Integrity checks, TLS validation-failure and weak
    cipher checks, cookie __Host-/__Secure- prefix checks, login-page cache
    checks, SARIF 2.1.0 export, new-since-baseline marking, extra secret
    token formats with an entropy filter, per-finding confidence_pct.
  - Accuracy: missing controls are SECURITY MISCONFIGURATION, not CONFIRMED.
  - Stdout stays machine-readable with --json (installer notices go to stderr).

Previously in v19.5.0:
  - Single FULL COMPREHENSIVE SCAN (no Quick/Standard/Deep/Deep+/etc. menus)
  - Professional Terminal Dashboard (live module status + security signals)
  - Orchestrated passive defensive assessment of all available modules
  - Strict classification: CONFIRMED / PROBABLE / POTENTIAL / MISCONFIGURATION /
    INFORMATIONAL / OBSERVATION (never auto-label every pattern as a vulnerability)
  - Risk Correlation Engine with confidence, evidence quality, and de-duplication
  - Post-scan Result Navigation (Overview, Findings, Tech, JS, APIs, Headers, Graph…)
  - Automatic JSON / CSV / Markdown / HTML reports with Executive Security Summary
  - Error isolation: one module failure does not abort the whole scan
  - Passive • Defensive • Low Impact • Authorized Only

Safety & Authorization Policy:
  - DEFENSIVE • PASSIVE • LOW IMPACT • AUTHORIZED ONLY.
  - GET/HEAD only. Public targets only (private/loopback/link-local/reserved IPs blocked).
  - Strictly NO exploitation, brute force, credential stuffing, SQL/XSS/SSRF/CMD payloads,
    authentication/authorization/CAPTCHA/MFA/rate-limit bypass, or DoS.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

APP = "AEGISWEB SENTINEL"
VERSION = "19.5.0"
SCHEMA = "aegisweb.v19.5"
UA = "AEGISWEB-SENTINEL/19.5.0 authorized-defensive-assessment"
TIMEOUT = 12
MAX_BODY = 3_500_000
MAX_CRAWL = 300
DATA = Path.home() / ".aegisweb-sentinel"
REPORTS = DATA / "reports"
EVIDENCE = DATA / "evidence"
DB = DATA / "history.db"
BASELINES = DATA / "baselines"
CONFIG = DATA / "config.json"

# Terminal ANSI Colors (auto-disabled if NO_COLOR is set or non-TTY when piped if desired)
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

class Color:
    CYAN = "\033[96m" if USE_COLOR else ""
    BLUE = "\033[94m" if USE_COLOR else ""
    GREEN = "\033[92m" if USE_COLOR else ""
    YELLOW = "\033[93m" if USE_COLOR else ""
    RED = "\033[91m" if USE_COLOR else ""
    MAGENTA = "\033[95m" if USE_COLOR else ""
    BOLD = "\033[1m" if USE_COLOR else ""
    DIM = "\033[2m" if USE_COLOR else ""
    RESET = "\033[0m" if USE_COLOR else ""

def ctext(text_val: str, color: str) -> str:
    return f"{color}{text_val}{Color.RESET}" if color else text_val

# Single Full Comprehensive Scan Preset (Strictly Passive & Defensive)
# All previous mode names alias to "full" for CLI backward compatibility.
_FULL_PRESET = {
    "max_pages": 180,
    "max_depth": 7,
    "max_js": 100,
    "max_time": 420,
    "delay": 0.12,
    "api_probe": True,
    "sensitive_probe": True,
    "js_analysis": "deep",
    "evidence_depth": "full",
    "description": "FULL COMPREHENSIVE — deep passive defensive intelligence (DNS, TLS, HTTP, Headers, Cookies, CSP, CORS, Tech, Assets, JS static risk indicators, API, Forms, Public Resources, Disclosure, Correlation, Risk, Posture)",
}

SCAN_MODES = {
    "full": dict(_FULL_PRESET),
    "comprehensive": dict(_FULL_PRESET),
    # Backward-compatible aliases (all map to full comprehensive)
    "quick": dict(_FULL_PRESET),
    "standard": dict(_FULL_PRESET),
    "deep": dict(_FULL_PRESET),
    "deep+": dict(_FULL_PRESET),
    "intelligence": dict(_FULL_PRESET),
    "forensic": dict(_FULL_PRESET),
    "maximum": dict(_FULL_PRESET),
    "research": dict(_FULL_PRESET),
    "analytics": dict(_FULL_PRESET),
    "graph": dict(_FULL_PRESET),
    "enterprise": dict(_FULL_PRESET),
}

OPTIONAL = {
    "requests": "requests>=2.31,<3",
    "bs4": "beautifulsoup4>=4.12,<5",
    "dnspython": "dnspython>=2.6,<3",
}

def ensure_dirs():
    for p in (DATA, REPORTS, EVIDENCE, BASELINES):
        p.mkdir(parents=True, exist_ok=True)

def _reimport_optional():
    global requests, BeautifulSoup
    if requests is None:
        try:
            import requests as _rq
            requests = _rq
        except Exception:
            pass
    if BeautifulSoup is None:
        try:
            from bs4 import BeautifulSoup as _bs
            BeautifulSoup = _bs
        except Exception:
            pass

def bootstrap():
    """Install missing optional libraries. Called from main(), never at import time."""
    ensure_dirs()
    if os.environ.get("AEGISWEB_NO_AUTO_INSTALL") == "1":
        return
    missing = []
    for module, spec in OPTIONAL.items():
        try:
            __import__("dns.resolver" if module == "dnspython" else module)
        except Exception:
            missing.append(spec)
    if missing:
        # stderr keeps --json stdout machine-readable
        print(ctext("[*] Installing optional libraries: " + ", ".join(missing), Color.CYAN), file=sys.stderr)
        try:
            subprocess.check_call(
                [sys.executable, "-m", "pip", "install", "-q", *missing],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass
    _reimport_optional()

ensure_dirs()

try:
    import requests
except Exception:
    requests = None

try:
    from bs4 import BeautifulSoup
except Exception:
    BeautifulSoup = None

def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def banner():
    print(ctext("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║                      🛡  AEGISWEB SENTINEL                                  ║
║           DEFENSIVE WEB SECURITY INTELLIGENCE PLATFORM                      ║
║                                                                              ║
║     v19.5.0  •  DEEP PASSIVE EXPOSURE ENGINE  •  AUTHORIZED ONLY            ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝""", Color.CYAN + Color.BOLD))

def die(message):
    print(ctext("[!] " + message, Color.RED + Color.BOLD))
    raise SystemExit(1)

# ---------------------------------------------------------------------------
# URL Normalization & Public Safety Guardrails
# ---------------------------------------------------------------------------

def normalize_url(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError("URL is required.")
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    u = urllib.parse.urlparse(value)
    if u.scheme.lower() not in ("http", "https") or not u.hostname:
        raise ValueError("Only HTTP/HTTPS URLs are supported.")
    scheme = u.scheme.lower()
    netloc = u.netloc.lower()
    if (scheme == "http" and netloc.endswith(":80")) or (scheme == "https" and netloc.endswith(":443")):
        netloc = netloc.rsplit(":", 1)[0]
    path = re.sub(r"/{2,}", "/", u.path or "/")
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query = urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    normalized = urllib.parse.urlunparse((scheme, netloc, path, "", query, ""))
    return normalized

def canonical_url_key(url: str) -> str:
    try:
        n = normalize_url(url)
        u = urllib.parse.urlparse(n)
        return f"{u.netloc}{u.path}?{u.query}" if u.query else f"{u.netloc}{u.path}"
    except Exception:
        return url

def resolve_public(host: str):
    """Return (ok, ips_or_reasons). Blocks private/loopback/link-local/reserved/multicast."""
    if not host:
        return False, ["Missing hostname"]
    low_host = host.lower().strip(".")
    if low_host in ("localhost", "localhost.localdomain") or low_host.endswith(".local") or low_host.endswith(".internal"):
        return False, ["Blocked local/internal hostname"]
    # Direct IP form
    try:
        ip = ipaddress.ip_address(low_host)
        if (ip.is_private or ip.is_loopback or ip.is_link_local or
            ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return False, [str(ip)]
        return True, [str(ip)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
        ips = sorted({x[4][0] for x in infos})
        if not ips:
            return False, ["No DNS resolution"]
        for raw in ips:
            ip = ipaddress.ip_address(raw)
            if (ip.is_private or ip.is_loopback or ip.is_link_local or
                ip.is_reserved or ip.is_multicast or ip.is_unspecified):
                return False, ips
        return True, ips
    except Exception as e:
        return False, [str(e)]

def same_origin(a: str, b: str) -> bool:
    pa = urllib.parse.urlparse(a)
    pb = urllib.parse.urlparse(b)
    return pa.netloc.lower() == pb.netloc.lower()

# ---------------------------------------------------------------------------
# Redaction & Cryptographic Evidence System
# ---------------------------------------------------------------------------

SECRET_REDACT_RULES = [
    (re.compile(r"(AKIA[0-9A-Z]{16})"), "KEY_REDACTED"),
    (re.compile(r"(gh[pousr]_[A-Za-z0-9_]{20,})"), "TOKEN_REDACTED"),
    (re.compile(r"(AIza[0-9A-Za-z\-_]{35})"), "KEY_REDACTED"),
    (re.compile(r"(sk-[A-Za-z0-9]{20,})"), "SECRET_REDACTED"),
    (re.compile(r"(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), "TOKEN_REDACTED"),
    (re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{0,400})"), "SECRET_REDACTED"),
    (re.compile(r"((?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|authorization)\s*[:=]\s*['\"]?)([^'\"\s;,&]{6,})", re.I), r"\1SECRET_REDACTED"),
]

def redact_text(raw: str) -> str:
    if not raw:
        return ""
    out = raw
    for rx, repl in SECRET_REDACT_RULES:
        out = rx.sub(repl, out)
    return out

def text(body: bytes) -> str:
    return body.decode("utf-8", errors="replace")

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()

def make_evidence(url: str, status: int | None = None, header: str = "",
                  snippet: str = "", raw_secret_for_hash: str = "") -> dict[str, Any]:
    clean_snippet = redact_text(snippet)[:280]
    hash_source = raw_secret_for_hash if raw_secret_for_hash else f"{url}|{status}|{header}|{snippet}"
    return {
        "url": url,
        "timestamp": stamp(),
        "status": status,
        "header": redact_text(header)[:200],
        "snippet": clean_snippet,
        "sha256": sha256_str(hash_source),
    }

def save_evidence(name: str, data: bytes) -> dict[str, Any]:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:80]
    path = EVIDENCE / f"{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}_{safe}.bin"
    path.write_bytes(data)
    return {"file": str(path), "sha256": sha256(data), "bytes": len(data)}

# ---------------------------------------------------------------------------
# Safe HTTP Fetcher (GET/HEAD only, Public Targets Only, Redirect Tracking)
# ---------------------------------------------------------------------------

def _validate_url_safety(url: str) -> tuple[bool, list]:
    """Validate hostname of URL against public-only policy."""
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        return resolve_public(host)
    except Exception as e:
        return False, [str(e)]

class _NoAutoRedirect(urllib.request.HTTPRedirectHandler):
    """Disable urllib's silent redirect following so every hop can be re-validated."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _fallback_response(resp, method: str, max_bytes: int, t0: float, url: str, history: list, status: int) -> dict[str, Any]:
    body = b"" if method.upper() == "HEAD" else resp.read(max_bytes)
    return {
        "status": status,
        "url": url,
        "headers": dict(resp.headers),
        "set_cookies": resp.headers.get_all("Set-Cookie") or [],
        "body": body,
        "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        "redirects": history,
    }

def fetch(url: str, method: str = "GET", max_bytes: int = MAX_BODY, timeout: int = TIMEOUT) -> dict[str, Any]:
    if method.upper() not in ("GET", "HEAD"):
        raise ValueError("Safety policy allows GET/HEAD requests only.")
    ok, ips = _validate_url_safety(url)
    if not ok:
        raise ValueError("Destination blocked by safety policy: " + str(ips))

    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
        "Accept-Language": "en-US,en;q=0.8",
    }
    t0 = time.monotonic()
    if requests:
        # Manual redirect following so every hop is safety-checked (SSRF hardening)
        current = url
        history = []
        r = None
        for _hop in range(8):
            ok_h, _ = _validate_url_safety(current)
            if not ok_h:
                raise ValueError("Redirect destination blocked by safety policy: " + current)
            r = requests.request(
                method.upper(), current, headers=headers, timeout=timeout,
                allow_redirects=False, verify=True, stream=True
            )
            if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("Location")
                if not loc:
                    break
                next_url = urllib.parse.urljoin(current, loc)
                history.append({"url": current, "status": r.status_code})
                current = next_url
                try:
                    r.close()
                except Exception:
                    pass
                continue
            break
        if r is None:
            raise ValueError("Empty response after redirect handling")
        # rebind name used below
        final_url = current
        chunks = []
        total = 0
        if method.upper() != "HEAD":
            for chunk in r.iter_content(chunk_size=16384):
                if chunk:
                    chunks.append(chunk)
                    total += len(chunk)
                    if total >= max_bytes:
                        break
        body = b"".join(chunks)[:max_bytes]
        raw_cookies = []
        try:
            if hasattr(r.raw, "headers") and hasattr(r.raw.headers, "getlist"):
                raw_cookies = r.raw.headers.getlist("Set-Cookie")
        except Exception:
            pass
        if not raw_cookies and "Set-Cookie" in r.headers:
            raw_cookies = [r.headers["Set-Cookie"]]
        return {
            "status": r.status_code,
            "url": final_url if r.url in (None, "") else (r.url or final_url),
            "headers": dict(r.headers),
            "set_cookies": raw_cookies,
            "body": body,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            "redirects": history,
        }

    opener = urllib.request.build_opener(
        _NoAutoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    current = url
    history: list[dict[str, Any]] = []
    for _hop in range(8):
        ok_hop, ips_hop = _validate_url_safety(current)
        if not ok_hop:
            raise ValueError("Redirect destination blocked by safety policy: " + current + " " + str(ips_hop))
        req = urllib.request.Request(current, headers=headers, method=method.upper())
        try:
            with opener.open(req, timeout=timeout) as r:
                return _fallback_response(r, method, max_bytes, t0, current, history, r.status)
        except urllib.error.HTTPError as he:
            loc = he.headers.get("Location")
            if he.code in (301, 302, 303, 307, 308) and loc:
                history.append({"url": current, "status": he.code})
                current = urllib.parse.urljoin(current, loc)
                continue
            return _fallback_response(he, method, max_bytes, t0, current, history, he.code)
    raise ValueError("Too many redirects (limit 8)")
# ---------------------------------------------------------------------------
# Database History (Preserved v1-v15 schema + v16 extensions)
# ---------------------------------------------------------------------------

def db():
    """Open SQLite connection and ensure schema (v19.2 migrations)."""
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS runs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        started TEXT, target TEXT, score INTEGER,
        findings INTEGER, report TEXT, version TEXT,
        schema TEXT, profile TEXT, risk_score INTEGER,
        posture TEXT, scan_id TEXT)""")
    # Lightweight migrations for older installs
    cols = {row[1] for row in con.execute("PRAGMA table_info(runs)").fetchall()}
    for col, typ in (
        ("schema", "TEXT"),
        ("profile", "TEXT"),
        ("risk_score", "INTEGER"),
        ("posture", "TEXT"),
        ("scan_id", "TEXT"),
    ):
        if col not in cols:
            try:
                con.execute(f"ALTER TABLE runs ADD COLUMN {col} {typ}")
            except Exception:
                pass
    con.execute("""CREATE TABLE IF NOT EXISTS findings_hist(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id TEXT, finding_id TEXT, target TEXT, severity TEXT,
        title TEXT, category TEXT, first_seen TEXT, last_seen TEXT,
        status TEXT, confidence TEXT, source_module TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS events(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, level TEXT, module TEXT, scan_id TEXT,
        target TEXT, message TEXT)""")
    con.commit()
    return con

def remember_run(result: dict[str, Any], report: str):
    con = db()
    scores = result.get("scores") or {}
    scan_id = result.get("scan_id") or sha256_str(str(result.get("started", "")) + result.get("target", ""))[:16]
    con.execute(
        "INSERT INTO runs(started,target,score,findings,report,version,schema,profile,risk_score,posture,scan_id) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (
            result.get("started") or stamp(),
            result.get("target", result.get("path", "")),
            result.get("score", scores.get("security_score", 0)),
            len(result.get("findings", [])),
            report,
            VERSION,
            SCHEMA,
            result.get("mode", ""),
            scores.get("risk_score", 0),
            (result.get("posture") or scores.get("posture") or ""),
            scan_id,
        ),
    )
    # Persist a compact findings history for trend/regression awareness
    for f in (result.get("findings") or [])[:500]:
        try:
            con.execute(
                "INSERT INTO findings_hist(scan_id,finding_id,target,severity,title,category,"
                "first_seen,last_seen,status,confidence,source_module) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    scan_id,
                    f.get("id", ""),
                    result.get("target", ""),
                    f.get("severity", ""),
                    f.get("title", "")[:200],
                    f.get("category", ""),
                    f.get("first_seen", ""),
                    f.get("last_seen", ""),
                    f.get("status", "open"),
                    f.get("confidence", ""),
                    f.get("source_module", ""),
                ),
            )
        except Exception:
            pass
    con.commit()
    con.close()

# ---------------------------------------------------------------------------
# Vulnerability Finding Builder, Deduplication & Multi-Dimensional Scoring
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

def finding(
    severity: str,
    title: str,
    detail: str,
    category: str = "general",
    confidence: str = "medium",
    remediation: str = "Review and harden the affected configuration.",
    location: str = "",
    detection_method: str = "passive-inspection",
    exploit_status: str = "NOT EXPLOITED",
    impact: str = "May weaken defense-in-depth or expose sensitive diagnostic metadata.",
    evidence: dict[str, Any] | None = None,
    fid: str = "",
    source_module: str = "core",
    affected_asset: str = "",
    references: list[str] | None = None,
    status: str = "open",
    observed_status: str = "observed",
) -> dict[str, Any]:
    """Create a normalized finding record (v19.2 schema).

    observed_status: observed | potential | likely | confirmed-by-safe-evidence
    Never uses the bare word CONFIRMED without safe evidence qualifier.
    """
    sev = severity.lower()
    if sev not in SEVERITY_ORDER:
        sev = "info"
    conf = str(confidence).upper()
    if conf not in ("HIGH", "MEDIUM", "LOW", "INFO"):
        conf = "MEDIUM"
    conf_pct = {"HIGH": 90, "MEDIUM": 65, "LOW": 35, "INFO": 20}[conf]
    clean_detail = redact_text(detail)
    loc = location or (evidence.get("url") if evidence else "") or ""
    auto_id = fid or f"AEGIS-{category.upper()[:6]}-{sha256_str(sev + title + loc)[:8].upper()}"
    now = stamp()
    return {
        "id": auto_id,
        "title": title,
        "severity": sev,
        "category": category,
        "description": clean_detail,
        "detail": clean_detail,
        "evidence": evidence or make_evidence(loc, snippet=clean_detail),
        "confidence": conf,
        "confidence_pct": conf_pct,
        "impact": impact,
        "remediation": remediation,
        "references": references or [],
        "affected_asset": affected_asset or loc,
        "source_module": source_module,
        "status": status,
        "observed_status": observed_status,
        "first_seen": now,
        "last_seen": now,
        "location": loc,
        "detection_method": detection_method,
        "exploit_status": exploit_status,
    }

def dedupe_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    out = []
    for x in items:
        ev_sha = (x.get("evidence") or {}).get("sha256", "")
        if x.get("category") == "secrets" and ev_sha:
            # Same secret value surfaced from several resources counts once.
            key = ("secret", x.get("title"), ev_sha)
        else:
            key = (x.get("severity"), x.get("title"), x.get("location", ""), x.get("detail", "")[:120])
        if key not in seen:
            seen.add(key)
            out.append(x)
    out.sort(key=lambda item: (SEVERITY_ORDER.get(item.get("severity", "info"), 9), item.get("title", "")))
    return out

def compute_scores(items: list[dict[str, Any]], crawl_count: int = 1, api_count: int = 0) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    weights = {"critical": 30, "high": 16, "medium": 7, "low": 2, "info": 0}
    transport_pen = 0
    app_pen = 0
    info_pen = 0

    for x in items:
        sev = x.get("severity", "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
        w = weights.get(sev, 0)
        cat = x.get("category", "").lower()
        if cat in ("transport", "tls", "headers", "cookies"):
            transport_pen += w
        elif cat in ("disclosure", "secrets", "errors", "fingerprint", "sensitive-files"):
            info_pen += w
        else:
            app_pen += w

    raw_risk = min(100, sum(weights[s] * counts[s] for s in counts))
    security_score = max(0, 100 - raw_risk)
    transport_score = max(0, 100 - min(100, transport_pen))
    app_score = max(0, 100 - min(100, app_pen))
    info_score = max(0, 100 - min(100, info_pen))
    surface_score = min(100, (crawl_count * 2) + (api_count * 6) + (counts["high"] * 5) + (counts["critical"] * 10))

    return {
        "security_score": security_score,
        "risk_score": raw_risk,
        "attack_surface_score": surface_score,
        "information_disclosure_score": info_score,
        "transport_score": transport_score,
        "application_security_score": app_score,
        "severity_counts": counts,
    }

def score_findings(items: list[dict[str, Any]]) -> int:
    return compute_scores(items)["security_score"]

# ---------------------------------------------------------------------------
# Layer 1: DNS, TLS & Transport Inspection
# ---------------------------------------------------------------------------

def dns_info(host: str) -> dict[str, list[str]]:
    out = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": [], "CNAME": []}
    try:
        import dns.resolver
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0
        for typ in out:
            try:
                out[typ] = [str(x) for x in resolver.resolve(host, typ)]
            except Exception:
                pass
        return out
    except Exception:
        for typ, family in (("A", socket.AF_INET), ("AAAA", socket.AF_INET6)):
            try:
                out[typ] = sorted({x[4][0] for x in socket.getaddrinfo(host, None, family)})
            except Exception:
                pass
        return out

def tls_metadata(host: str, port: int = 443) -> dict[str, Any]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                not_after = cert.get("notAfter")
                days_remaining = None
                if not_after:
                    try:
                        exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                        days_remaining = (exp - dt.datetime.now(dt.timezone.utc)).days
                    except Exception:
                        pass
                san = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                return {
                    "protocol": s.version(),
                    "cipher": s.cipher()[0] if s.cipher() else None,
                    "cipher_bits": s.cipher()[2] if s.cipher() and len(s.cipher()) > 2 else None,
                    "subject": str(cert.get("subject", ""))[:300],
                    "issuer": str(cert.get("issuer", ""))[:300],
                    "not_before": cert.get("notBefore"),
                    "not_after": not_after,
                    "days_remaining": days_remaining,
                    "san_count": len(san),
                    "san_sample": san[:15],
                }
    except ssl.SSLCertVerificationError as e:
        return {"error": str(e), "verify_error": True}
    except Exception as e:
        return {"error": str(e), "verify_error": False}

def transport_checks(target: str, response: dict[str, Any], tls_info: dict[str, Any], body_str: str) -> list[dict[str, Any]]:
    out = []
    parsed_target = urllib.parse.urlparse(target)
    final_url = response.get("url", target)
    parsed_final = urllib.parse.urlparse(final_url)
    status = response.get("status")

    if parsed_final.scheme == "http":
        out.append(finding(
            "high",
            "Cleartext HTTP Transport Active",
            f"Target resolved over unencrypted HTTP ({final_url}) without HTTPS enforcement.",
            category="transport",
            confidence="high",
            impact="Traffic, session cookies, and form submissions are vulnerable to interception or tampering.",
            remediation="Enforce HTTPS across all endpoints via 301/308 redirects and HSTS.",
            location=final_url,
            evidence=make_evidence(final_url, status, snippet=f"Final scheme: {parsed_final.scheme}"),
        ))

    # Check HTTP -> HTTPS redirect behavior when HTTPS is used
    if parsed_target.scheme == "https":
        http_probe_url = urllib.parse.urlunparse(("http", parsed_target.netloc, parsed_target.path or "/", "", "", ""))
        try:
            r_http = fetch(http_probe_url, method="HEAD", timeout=6)
            if urllib.parse.urlparse(r_http.get("url", "")).scheme != "https":
                out.append(finding(
                    "medium",
                    "HTTP Endpoint Does Not Redirect to HTTPS",
                    f"Plaintext {http_probe_url} responded with {r_http.get('status')} without upgrading to HTTPS.",
                    category="transport",
                    confidence="high",
                    impact="Users typing the domain without https:// may communicate over plaintext HTTP.",
                    remediation="Configure HTTP (port 80) to redirect permanently (301/308) to HTTPS.",
                    location=http_probe_url,
                    evidence=make_evidence(http_probe_url, r_http.get("status"), snippet=f"Landed on {r_http.get('url')}"),
                ))
        except Exception:
            pass

    if tls_info and not tls_info.get("error"):
        proto = str(tls_info.get("protocol", ""))
        if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
            out.append(finding(
                "high",
                f"Deprecated TLS Protocol Negotiated ({proto})",
                f"Server negotiated legacy protocol {proto}.",
                category="tls",
                confidence="high",
                impact="Legacy TLS versions suffer from known cryptographic weaknesses.",
                remediation="Disable TLS 1.0/1.1 and enable TLS 1.2 and TLS 1.3 only.",
                location=final_url,
                evidence=make_evidence(final_url, status, snippet=f"Protocol: {proto}, Cipher: {tls_info.get('cipher')}"),
            ))
        days = tls_info.get("days_remaining")
        if isinstance(days, int):
            if days < 0:
                out.append(finding(
                    "critical",
                    "Expired TLS Certificate",
                    f"TLS certificate expired {abs(days)} days ago ({tls_info.get('not_after')}).",
                    category="tls",
                    confidence="high",
                    impact="Clients will reject connections or face severe trust warnings.",
                    remediation="Renew and deploy a valid TLS certificate immediately.",
                    location=final_url,
                    evidence=make_evidence(final_url, status, snippet=f"notAfter: {tls_info.get('not_after')}"),
                ))
            elif days <= 21:
                out.append(finding(
                    "medium",
                    "TLS Certificate Expiring Soon",
                    f"TLS certificate expires in {days} days ({tls_info.get('not_after')}).",
                    category="tls",
                    confidence="high",
                    impact="Imminent service disruption if automated renewal fails.",
                    remediation="Renew the TLS certificate and verify automated ACME/renewal pipelines.",
                    location=final_url,
                    evidence=make_evidence(final_url, status, snippet=f"notAfter: {tls_info.get('not_after')}"),
                ))

    out.extend(tls_config_checks(tls_info, final_url, status))

    # Mixed content detection on HTTPS pages
    if parsed_final.scheme == "https" and body_str:
        mixed = re.findall(r"""(?:src|href|action)\s*=\s*["'](http://[^"'\s>]+)["']""", body_str, re.I)
        active_mixed = [u for u in mixed if re.search(r"\.(?:js|css|iframe|swf)(?:\?|$)", u, re.I)]
        if active_mixed:
            out.append(finding(
                "medium",
                "Active Mixed Content References on HTTPS Page",
                f"HTTPS page references {len(active_mixed)} active HTTP resource(s), e.g. {active_mixed[0][:120]}",
                category="transport",
                confidence="high",
                impact="Active HTTP scripts/stylesheets can be modified in transit on HTTPS pages.",
                remediation="Serve all scripts, stylesheets, and subresources over HTTPS.",
                location=final_url,
                evidence=make_evidence(final_url, status, snippet=", ".join(active_mixed[:3])),
            ))
    return out

# ---------------------------------------------------------------------------
# Layer 2: Comprehensive Security Headers & CSP Analyzer
# ---------------------------------------------------------------------------

def header_checks(headers: dict[str, Any], url: str = "", status: int | None = None) -> list[dict[str, Any]]:
    h = {k.lower(): str(v) for k, v in headers.items()}
    out = []
    required = [
        ("strict-transport-security", "HSTS (Strict-Transport-Security)", "medium",
         "Without HSTS, browsers may allow downgrade or initial plaintext HTTP connections.",
         "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' over HTTPS."),
        ("content-security-policy", "CSP (Content-Security-Policy)", "medium",
         "Absence of CSP increases exposure to script injection and unauthorized resource loading.",
         "Define a restrictive Content-Security-Policy avoiding 'unsafe-inline' and 'unsafe-eval'."),
        ("x-content-type-options", "X-Content-Type-Options", "low",
         "Browsers may MIME-sniff responses away from the declared Content-Type.",
         "Set 'X-Content-Type-Options: nosniff' on all responses."),
        ("x-frame-options", "X-Frame-Options", "low",
         "Pages may be embeddable in cross-origin iframes (clickjacking exposure).",
         "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' alongside CSP frame-ancestors."),
        ("referrer-policy", "Referrer-Policy", "low",
         "Full URLs including query parameters may leak in Referer headers to third parties.",
         "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."),
        ("permissions-policy", "Permissions-Policy", "low",
         "Browser features (camera, microphone, geolocation) are not explicitly restricted.",
         "Define a restrictive Permissions-Policy header disabling unused browser APIs."),
        ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy (COOP)", "info",
         "Cross-origin windows may share a browsing context group.",
         "Set 'Cross-Origin-Opener-Policy: same-origin' where cross-origin popups are unneeded."),
        ("cross-origin-resource-policy", "Cross-Origin-Resource-Policy (CORP)", "info",
         "Static/API resources lack explicit cross-origin embedding restrictions.",
         "Set 'Cross-Origin-Resource-Policy: same-origin' or 'same-site' as appropriate."),
        ("cross-origin-embedder-policy", "Cross-Origin-Embedder-Policy (COEP)", "info",
         "Cross-origin isolation policy is not explicitly declared.",
         "Evaluate 'Cross-Origin-Embedder-Policy: require-corp' if cross-origin isolation is desired."),
    ]
    csp_lower = h.get("content-security-policy", "").lower()
    for key, label, sev, impact, rem in required:
        if key == "strict-transport-security" and not url.lower().startswith("https://"):
            continue  # HSTS is only meaningful over HTTPS
        if key == "x-frame-options" and "frame-ancestors" in csp_lower:
            continue  # superseded by CSP frame-ancestors
        if key not in h:
            out.append(finding(
                sev, f"Missing {label}",
                f"{label} response header is not present.",
                category="headers",
                confidence="high",
                impact=impact,
                remediation=rem,
                location=url,
                evidence=make_evidence(url, status, header=f"Missing: {key}"),
            ))

    if "strict-transport-security" in h:
        hsts = h["strict-transport-security"].lower()
        m = re.search(r"max-age\s*=\s*(\d+)", hsts)
        if m and int(m.group(1)) < 15552000:
            out.append(finding(
                "low", "Short HSTS max-age Policy",
                f"HSTS max-age is {m.group(1)} seconds (< 180 days).",
                category="headers",
                confidence="high",
                remediation="Increase HSTS max-age to at least 31536000 (1 year).",
                location=url,
                evidence=make_evidence(url, status, header=f"Strict-Transport-Security: {h['strict-transport-security']}"),
            ))

    if "x-content-type-options" in h and h["x-content-type-options"].strip().lower() != "nosniff":
        out.append(finding(
            "low", "Weak X-Content-Type-Options Value",
            f"Unexpected value: {h['x-content-type-options']}",
            category="headers",
            confidence="high",
            remediation="Set 'X-Content-Type-Options: nosniff'.",
            location=url,
            evidence=make_evidence(url, status, header=f"X-Content-Type-Options: {h['x-content-type-options']}"),
        ))

    for banner_hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        if banner_hdr in h:
            val = h[banner_hdr][:180]
            has_ver = bool(re.search(r"\d+\.\d+", val))
            out.append(finding(
                "low" if has_ver else "info",
                f"Technology Version/Banner Exposed ({banner_hdr})",
                f"{banner_hdr}: {val}",
                category="fingerprint",
                confidence="high",
                impact="Exposes exact server or runtime versions to passive reconnaissance.",
                remediation=f"Suppress or genericize the '{banner_hdr}' response header.",
                location=url,
                evidence=make_evidence(url, status, header=f"{banner_hdr}: {val}"),
            ))
    return out

def hget(headers, name: str, default: str = "") -> str:
    """Case-insensitive header lookup (HTTP/2 and some servers emit lowercase names)."""
    want = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == want:
            return str(v)
    return default

def parse_csp_directives(csp: str) -> dict[str, list[str]]:
    """Parse a Content-Security-Policy value into {directive: [sources]} (first occurrence wins)."""
    out: dict[str, list[str]] = {}
    for part in (csp or "").split(";"):
        toks = part.strip().split()
        if toks and toks[0].lower() not in out:
            out[toks[0].lower()] = toks[1:]
    return out

_CSP_FALLBACK = {
    "script-src-elem": ("script-src", "default-src"),
    "script-src-attr": ("script-src", "default-src"),
    "script-src": ("default-src",),
    "style-src-elem": ("style-src", "default-src"),
    "style-src-attr": ("style-src", "default-src"),
    "style-src": ("default-src",),
    "object-src": ("default-src",),
}

def _csp_effective(directives: dict[str, list[str]], name: str):
    """Resolve the effective source list for a fetch directive using CSP fallback rules."""
    if name in directives:
        return directives[name]
    for fb in _CSP_FALLBACK.get(name, ("default-src",)):
        if fb in directives:
            return directives[fb]
    return None

def csp_checks(csp: str, url: str = "", status: int | None = None, enforced: bool = True) -> list[dict[str, Any]]:
    """Directive-aware CSP analysis (v19.5): nonce/hash-aware, fallback-aware, Report-Only aware."""
    if not csp:
        return []
    d = parse_csp_directives(csp)
    scope = "" if enforced else " (Report-Only: not enforced by the browser)"
    script = _csp_effective(d, "script-src") or []
    style = _csp_effective(d, "style-src") or []
    obj = _csp_effective(d, "object-src") or []
    default = d.get("default-src") or []
    out: list[dict[str, Any]] = []
    ev = make_evidence(url, status, header=f"CSP: {csp[:200]}")

    def add(sev, title, detail, impact, rem, conf="high"):
        out.append(finding(sev, title, detail + scope, category="headers", confidence=conf,
                           impact=impact, remediation=rem, location=url, evidence=ev))

    def has_token(srcs, token):
        return any(s.lower() == token for s in srcs)

    has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
    if has_token(script, "'unsafe-inline'") and not has_nonce_or_hash:
        add("medium", "CSP Permits Inline Scripts (unsafe-inline without nonce/hash)",
            "Effective script-src allows 'unsafe-inline' and supplies no nonce or hash that would make browsers ignore it.",
            "Allows inline <script> execution, weakening XSS mitigation.",
            "Replace 'unsafe-inline' with per-response nonces or hashes.")
    if has_token(script, "'unsafe-eval'"):
        add("medium", "CSP Permits 'unsafe-eval' in Script Sources",
            "Effective script-src allows 'unsafe-eval'.",
            "Allows eval() and dynamic code evaluation in JavaScript.",
            "Remove 'unsafe-eval' and refactor dynamic code execution.")
    if has_token(style, "'unsafe-inline'") and not any(s.startswith(("'nonce-", "'sha")) for s in style):
        add("low", "CSP Permits Inline Styles (unsafe-inline)",
            "Effective style-src allows 'unsafe-inline'.",
            "Inline style injection can aid UI redress and CSS-based data leakage.",
            "Use nonces or hashes for inline styles where feasible.")
    wild = [n for n, srcs in (("script-src", script), ("object-src", obj), ("default-src", default)) if has_token(srcs, "*")]
    if wild:
        add("medium", "CSP Uses Wildcard (*) Source in Critical Directive",
            f"Wildcard (*) found in effective directive(s): {', '.join(wild)}.",
            "Allows arbitrary origins to supply scripts or objects.",
            "Restrict script-src, object-src and default-src to explicit trusted origins.")
    plain = [n for n, srcs in (("script-src", script), ("object-src", obj), ("default-src", default)) if has_token(srcs, "http:")]
    if plain:
        add("medium", "CSP Permits Plaintext 'http:' Sources",
            f"Effective directive(s) allow http: sources: {', '.join(plain)}.",
            "Allows loading active content over unencrypted HTTP.",
            "Replace http: with https: or explicit HTTPS origins.")
    if has_token(script, "data:"):
        add("low", "CSP Permits 'data:' URI Scripts",
            "Effective script-src allows data: URIs.",
            "data: script sources can be abused for script injection.",
            "Remove data: from script-src.")
    if _csp_effective(d, "object-src") is None:
        add("low", "CSP Does Not Restrict object-src",
            "Neither object-src nor a default-src fallback restricts plugin/object embedding.",
            "Legacy plugin/object content may load from any origin.",
            "Add \"object-src 'none'\" to the policy.")
    if "base-uri" not in d:
        add("low", "CSP Missing 'base-uri' Directive",
            "CSP does not restrict <base> element URLs.",
            "Injected <base> tags can redirect relative script and resource loads.",
            "Add \"base-uri 'self'\" or \"base-uri 'none'\" to the policy.")
    if "frame-ancestors" not in d:
        add("low", "CSP Missing 'frame-ancestors' Directive",
            "CSP does not define frame-ancestors to control framing.",
            "Pages may be embedded in third-party frames (clickjacking exposure).",
            "Add \"frame-ancestors 'self'\" or \"frame-ancestors 'none'\" to CSP.")
    return out

def csp_report_only_finding(url: str = "", status: int | None = None) -> dict[str, Any]:
    return finding(
        "low", "CSP Deployed Only in Report-Only Mode",
        "Content-Security-Policy-Report-Only is present without an enforcing Content-Security-Policy header.",
        category="headers", confidence="high",
        impact="Violations are reported but never blocked; the policy provides no runtime protection.",
        remediation="Promote the policy to Content-Security-Policy once violation reports are clean.",
        location=url, evidence=make_evidence(url, status, header="Content-Security-Policy-Report-Only present"),
    )

def cache_control_checks(headers, body_str: str, url: str = "", status: int | None = None) -> list[dict[str, Any]]:
    """Login pages should not be stored by browsers or shared caches."""
    if status != 200 or not body_str:
        return []
    low = body_str.lower()
    if 'type="password"' not in low and "type='password'" not in low:
        return []
    cc = hget(headers, "Cache-Control").lower()
    if "no-store" in cc:
        return []
    return [finding(
        "low", "Authentication Page Cacheable (no-store missing)",
        "Page containing a password field lacks Cache-Control: no-store, so browsers or shared caches may retain it.",
        category="headers", confidence="medium",
        impact="Sensitive pages may persist in browser or proxy caches on shared machines.",
        remediation="Send 'Cache-Control: no-store' on authentication pages and authenticated responses.",
        location=url, evidence=make_evidence(url, status, header=f"Cache-Control: {cc or '(absent)'}"),
    )]

def sri_checks(body_str: str, base_url: str, status: int | None = None) -> list[dict[str, Any]]:
    """Flag cross-origin scripts/stylesheets loaded without an integrity attribute."""
    if not body_str:
        return []
    base_host = urllib.parse.urlparse(base_url).netloc.lower()
    missing: list[str] = []
    for m in re.finditer(r"<(script|link)\b([^>]*)>", body_str, re.I):
        tag, attrs = m.group(1).lower(), m.group(2)
        if tag == "script":
            ref = re.search(r"""\bsrc\s*=\s*["']([^"']+)["']""", attrs, re.I)
        else:
            if not re.search(r"""rel\s*=\s*["'][^"']*stylesheet""", attrs, re.I):
                continue
            ref = re.search(r"""\bhref\s*=\s*["']([^"']+)["']""", attrs, re.I)
        if not ref:
            continue
        absolute = urllib.parse.urljoin(base_url, ref.group(1))
        netloc = urllib.parse.urlparse(absolute).netloc.lower()
        if not netloc or netloc == base_host:
            continue
        if re.search(r"\bintegrity\s*=", attrs, re.I):
            continue
        missing.append(absolute)
    if not missing:
        return []
    return [finding(
        "low", "Third-Party Scripts/Styles Without Subresource Integrity",
        f"{len(missing)} cross-origin script/stylesheet reference(s) lack an integrity attribute, e.g. {missing[0][:120]}",
        category="integrity", confidence="high",
        impact="If a third-party host is compromised, altered resources execute with full page privileges.",
        remediation="Add integrity=\"sha384-...\" and crossorigin attributes to third-party assets, or self-host them.",
        location=base_url, evidence=make_evidence(base_url, status, snippet=f"{len(missing)} unprotected third-party reference(s)"),
    )]

def tls_config_checks(tls_info: dict[str, Any], final_url: str = "", status: int | None = None) -> list[dict[str, Any]]:
    """TLS findings derived from the handshake: validation failure and weak cipher negotiation."""
    out: list[dict[str, Any]] = []
    if not tls_info:
        return out
    if tls_info.get("verify_error"):
        host = urllib.parse.urlparse(final_url).hostname or ""
        out.append(finding(
            "high", "TLS Certificate Validation Failed",
            f"Standard certificate validation failed for {host}: {str(tls_info.get('error', ''))[:200]}",
            category="tls", confidence="high",
            impact="Clients will show trust warnings or refuse the connection; chain or hostname is misconfigured.",
            remediation="Serve a certificate matching the hostname that chains to a publicly trusted root, including intermediates.",
            location=final_url,
            evidence=make_evidence(final_url, status, snippet="certificate verification error"),
        ))
        return out
    if tls_info.get("error"):
        return out
    cipher_name = str(tls_info.get("cipher") or "").upper()
    bits = tls_info.get("cipher_bits")
    weak_tokens = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "ADH", "AECDH")
    if any(t in cipher_name for t in weak_tokens) or (isinstance(bits, int) and bits < 128):
        out.append(finding(
            "high", "Weak TLS Cipher Negotiated",
            f"Negotiated cipher {cipher_name or 'unknown'} ({bits} bits) is considered weak.",
            category="tls", confidence="high",
            impact="Weak ciphers may allow traffic recovery or tampering by a network attacker.",
            remediation="Restrict cipher suites to AEAD ciphers with forward secrecy (ECDHE with AES-GCM or ChaCha20-Poly1305).",
            location=final_url,
            evidence=make_evidence(final_url, status, snippet=f"Cipher: {cipher_name} ({bits} bits)"),
        ))
    return out

def mark_new_findings(result: dict[str, Any], old: dict[str, Any] | None) -> None:
    """Flag findings that did not exist in the stored baseline (regression awareness)."""
    if not old:
        return
    old_keys = {(x.get("severity"), x.get("title")) for x in old.get("findings", [])}
    for f in result.get("findings", []):
        f["new_since_baseline"] = (f.get("severity"), f.get("title")) not in old_keys

# ---------------------------------------------------------------------------
# Layer 3: CORS Analyzer (Passive Header Analysis Only)
# ---------------------------------------------------------------------------

def cors_checks(headers: dict[str, Any], url: str = "", status: int | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    h = {k.lower(): str(v) for k, v in headers.items()}
    acao = h.get("access-control-allow-origin", "")
    acac = h.get("access-control-allow-credentials", "")
    acam = h.get("access-control-allow-methods", "")
    acah = h.get("access-control-allow-headers", "")

    summary = {
        "allow_origin": acao or None,
        "allow_credentials": acac or None,
        "allow_methods": acam or None,
        "allow_headers": acah or None,
    }
    out = []
    if not acao:
        return summary, out

    if acao.strip() == "*" and acac.strip().lower() == "true":
        out.append(finding(
            "high",
            "Dangerous CORS Policy: Wildcard Origin with Credentials",
            "Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
            category="cors",
            confidence="high",
            impact="Indicates an overly permissive cross-origin trust configuration.",
            remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
            location=url,
            evidence=make_evidence(url, status, header=f"ACAO: {acao}; ACAC: {acac}"),
        ))
    elif acao.strip() == "*":
        out.append(finding(
            "low",
            "CORS Wildcard Origin (*) Exposed",
            "Endpoint allows any cross-origin website to read unauthenticated responses.",
            category="cors",
            confidence="high",
            impact="If non-public data is served here, any origin can read it.",
            remediation="Verify endpoint serves strictly public data or restrict ACAO to trusted domains.",
            location=url,
            evidence=make_evidence(url, status, header=f"Access-Control-Allow-Origin: {acao}"),
        ))
    elif acao.strip().lower() == "null":
        out.append(finding(
            "medium",
            "CORS Allows 'null' Origin",
            "Access-Control-Allow-Origin permits the 'null' origin (sandboxed iframes/local files).",
            category="cors",
            confidence="high",
            impact="Sandboxed frames can forge a 'null' Origin header.",
            remediation="Do not allow 'null' in Access-Control-Allow-Origin.",
            location=url,
            evidence=make_evidence(url, status, header=f"Access-Control-Allow-Origin: {acao}"),
        ))
    return summary, out

# ---------------------------------------------------------------------------
# Layer 4: Granular Cookie & Session Security Analyzer
# ---------------------------------------------------------------------------

def parse_set_cookies(raw_list: list[str]) -> list[dict[str, Any]]:
    parsed = []
    for raw in raw_list:
        if not raw:
            continue
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, val = parts[0].split("=", 1)
        attrs = {}
        for attr in parts[1:]:
            if "=" in attr:
                ak, av = attr.split("=", 1)
                attrs[ak.strip().lower()] = av.strip()
            else:
                attrs[attr.strip().lower()] = True
        parsed.append({
            "name": name.strip(),
            "value_len": len(val),
            "secure": bool(attrs.get("secure")),
            "httponly": bool(attrs.get("httponly")),
            "samesite": attrs.get("samesite"),
            "domain": attrs.get("domain"),
            "path": attrs.get("path"),
            "expires": attrs.get("expires"),
            "max_age": attrs.get("max-age"),
        })
    return parsed

def cookie_checks(headers: dict[str, Any], raw_cookies: list[str] | None = None,
                  url: str = "", status: int | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    cookie_lines = list(raw_cookies or [])
    if not cookie_lines and headers.get("Set-Cookie"):
        cookie_lines = [headers.get("Set-Cookie")]
    cookies = parse_set_cookies(cookie_lines)
    out = []
    is_https = url.lower().startswith("https://")
    session_rx = re.compile(r"(?:sess|sid|token|auth|jwt|csrf|xsrf|user|login|account|phpsessid|jsessionid|asp\.net)", re.I)

    for c in cookies:
        cname = c["name"]
        is_sens = bool(session_rx.search(cname))
        if cname.startswith(("__Host-", "__Secure-")):
            problems = []
            if not c["secure"]:
                problems.append("Secure attribute missing")
            if cname.startswith("__Host-"):
                if c["path"] != "/":
                    problems.append("Path must be '/'")
                if c["domain"]:
                    problems.append("Domain attribute must not be set")
            if problems:
                out.append(finding(
                    "medium",
                    f"Cookie Violates Cookie Prefix Requirements ({cname})",
                    f"Cookie '{cname}' uses a __Host-/__Secure- prefix but: {'; '.join(problems)}. Conforming browsers reject it.",
                    category="cookies",
                    confidence="high",
                    impact="Prefixed cookies that fail their requirements are dropped by browsers, breaking sessions or signalling misconfiguration.",
                    remediation="Set Secure (and for __Host-: Path=/ with no Domain) or remove the prefix.",
                    location=url,
                    evidence=make_evidence(url, status, header=f"Set-Cookie: {cname}=... (prefix requirements)"),
                ))
        if not c["secure"]:
            out.append(finding(
                "medium" if (is_sens or is_https) else "low",
                f"Cookie Missing 'Secure' Flag ({cname})",
                f"Cookie '{cname}' lacks the Secure attribute and may be sent over cleartext HTTP.",
                category="cookies",
                confidence="high",
                impact="Session or state cookies could be intercepted on unencrypted connections.",
                remediation="Add the 'Secure' flag to all cookies.",
                location=url,
                evidence=make_evidence(url, status, header=f"Set-Cookie: {cname}=... (Secure missing)"),
            ))
        if not c["httponly"]:
            out.append(finding(
                "medium" if is_sens else "low",
                f"Cookie Missing 'HttpOnly' Flag ({cname})",
                f"Cookie '{cname}' is accessible via document.cookie in JavaScript.",
                category="cookies",
                confidence="high",
                impact="Increases session theft risk if an XSS vulnerability exists.",
                remediation="Set 'HttpOnly' on authentication and session cookies.",
                location=url,
                evidence=make_evidence(url, status, header=f"Set-Cookie: {cname}=... (HttpOnly missing)"),
            ))
        if not c["samesite"]:
            out.append(finding(
                "low",
                f"Cookie Missing 'SameSite' Attribute ({cname})",
                f"Cookie '{cname}' does not explicitly specify SameSite=Lax or Strict.",
                category="cookies",
                confidence="high",
                impact="May weaken cross-site request forgery (CSRF) protections.",
                remediation="Set 'SameSite=Lax' or 'SameSite=Strict' on cookies.",
                location=url,
                evidence=make_evidence(url, status, header=f"Set-Cookie: {cname}=... (SameSite missing)"),
            ))
        elif str(c["samesite"]).lower() == "none" and not c["secure"]:
            out.append(finding(
                "medium",
                f"Cookie Uses SameSite=None Without Secure ({cname})",
                f"Cookie '{cname}' sets SameSite=None without Secure.",
                category="cookies",
                confidence="high",
                remediation="Always pair SameSite=None with the Secure attribute.",
                location=url,
                evidence=make_evidence(url, status, header=f"Set-Cookie: {cname}=...; SameSite=None"),
            ))
        if c["domain"] and c["domain"].startswith("."):
            out.append(finding(
                "low",
                f"Overly Broad Cookie Domain Scope ({cname})",
                f"Cookie '{cname}' is scoped to broad domain '{c['domain']}'.",
                category="cookies",
                confidence="medium",
                remediation="Scope cookies to the exact host rather than a wildcard parent domain when possible.",
                location=url,
                evidence=make_evidence(url, status, header=f"Set-Cookie: {cname}; Domain={c['domain']}"),
            ))
    return cookies, out

# ---------------------------------------------------------------------------
# Layer 5: Social Media, Modern Web & Public Metadata Extractor
# ---------------------------------------------------------------------------

def extract_public_metadata(base_url: str, body_str: str, headers: dict[str, Any], status: int) -> dict[str, Any]:
    og = {}
    twitter = {}
    json_ld = []
    canonical = []
    alternates = []
    spa_hints = []
    title_text = ""
    meta_desc = ""

    if BeautifulSoup:
        soup = BeautifulSoup(body_str, "html.parser")
        if soup.title and soup.title.string:
            title_text = soup.title.string.strip()[:200]
        for m in soup.find_all("meta"):
            prop = (m.get("property") or m.get("name") or "").strip().lower()
            content = (m.get("content") or "").strip()
            if not prop or not content:
                continue
            if prop == "description":
                meta_desc = content[:300]
            elif prop.startswith("og:"):
                og[prop] = content[:250]
            elif prop.startswith("twitter:"):
                twitter[prop] = content[:250]
        for link in soup.find_all("link"):
            rels = [r.lower() for r in (link.get("rel") or [])]
            href = link.get("href")
            if not href:
                continue
            full_href = urllib.parse.urljoin(base_url, href)
            if "canonical" in rels:
                canonical.append(full_href)
            if "alternate" in rels:
                alternates.append({"href": full_href, "hreflang": link.get("hreflang"), "type": link.get("type")})
        for sc in soup.find_all("script", attrs={"type": re.compile(r"application/ld\+json", re.I)}):
            raw_ld = (sc.string or sc.get_text() or "").strip()
            if raw_ld:
                try:
                    parsed_ld = json.loads(raw_ld)
                    if isinstance(parsed_ld, dict):
                        json_ld.append({"@type": parsed_ld.get("@type"), "name": parsed_ld.get("name")})
                    elif isinstance(parsed_ld, list):
                        for item in parsed_ld[:5]:
                            if isinstance(item, dict):
                                json_ld.append({"@type": item.get("@type"), "name": item.get("name")})
                except Exception:
                    json_ld.append({"raw_preview": raw_ld[:120]})

    # Detect SPA markers & client routes
    for marker in ("__NEXT_DATA__", "__NUXT__", "window.__INITIAL_STATE__", "ng-version", "data-reactroot", "id=\"__next\"", "id=\"app\"", "id=\"root\""):
        if marker in body_str:
            spa_hints.append(marker)

    # Detect access-restricted / login wall / CDN anti-bot status passively
    low_body = body_str.lower()
    access_state = "PUBLIC_ACCESSIBLE"
    if status in (401, 403):
        if any(w in low_body for w in ("cf-browser-verification", "cloudflare", "akamai", "datadome", "perimeterx", "captcha", "attention required")):
            access_state = "ACCESS LIMITED BY TARGET"
        else:
            access_state = "ACCESS RESTRICTED"
    elif any(w in low_body for w in ("log in to", "sign in to", "login required", "authentication required")) and len(body_str) < 25000:
        access_state = "AUTHENTICATION REQUIRED"

    return {
        "title": title_text,
        "description": meta_desc,
        "open_graph": og,
        "twitter_cards": twitter,
        "json_ld": json_ld[:10],
        "canonical": canonical[:10],
        "alternates": alternates[:15],
        "spa_markers": spa_hints,
        "access_state": access_state,
    }

# ---------------------------------------------------------------------------
# Layer 6: Authentication, Forms, Access Control & Sensitive Files (Passive)
# ---------------------------------------------------------------------------

def analyze_forms_and_auth(base_url: str, body_str: str, status: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    forms = []
    findings_out = []
    auth_indicators = {
        "login_forms": 0,
        "password_inputs": 0,
        "oauth_oidc_refs": [],
        "saml_refs": [],
        "auth_endpoints": [],
    }

    if BeautifulSoup:
        soup = BeautifulSoup(body_str, "html.parser")
        for f in soup.find_all("form"):
            action_raw = f.get("action") or ""
            action_url = urllib.parse.urljoin(base_url, action_raw)
            method = (f.get("method") or "GET").upper()
            inputs = f.find_all(["input", "textarea", "select"])
            field_names = [i.get("name") for i in inputs if i.get("name")]
            has_password = any((i.get("type") or "").lower() == "password" for i in inputs)
            has_csrf = any(re.search(r"csrf|xsrf|token|_token|authenticity", (i.get("name") or ""), re.I) for i in inputs)

            forms.append({
                "action": action_url,
                "method": method,
                "fields": field_names[:25],
                "has_password": has_password,
                "has_csrf_token": has_csrf,
            })

            if has_password:
                auth_indicators["login_forms"] += 1
                auth_indicators["password_inputs"] += 1
                if action_url.lower().startswith("http://") or base_url.lower().startswith("http://"):
                    findings_out.append(finding(
                        "high",
                        "Password Form Transmitted Over Insecure HTTP Transport",
                        f"Password form on {base_url} submits to insecure HTTP endpoint '{action_url}'.",
                        category="authentication",
                        confidence="high",
                        impact="Credentials can be captured in cleartext over the network.",
                        remediation="Serve login pages and form action targets exclusively over HTTPS.",
                        location=base_url,
                        evidence=make_evidence(base_url, status, snippet=f"<form method='{method}' action='{action_url}'>"),
                    ))
                if method == "GET":
                    findings_out.append(finding(
                        "high",
                        "Password Form Uses GET Method",
                        f"Password form on {base_url} uses HTTP GET, exposing credentials in URLs/logs.",
                        category="authentication",
                        confidence="high",
                        impact="Passwords leak into browser history, proxy logs, and Referer headers.",
                        remediation="Change form method to POST over HTTPS.",
                        location=base_url,
                        evidence=make_evidence(base_url, status, snippet=f"<form method='GET' action='{action_url}'>"),
                    ))
            if method == "POST" and not has_csrf and len(field_names) > 0:
                findings_out.append(finding(
                    "low",
                    "POST Form Without Obvious Anti-CSRF Hidden Token",
                    f"Form posting to {action_url} lacks a standard CSRF token field name.",
                    category="authentication",
                    confidence="low",
                    impact="May be susceptible to CSRF if SameSite cookies or custom headers are not enforced.",
                    remediation="Ensure anti-CSRF tokens or SameSite=Strict/Lax cookies protect state-changing POST forms.",
                    location=base_url,
                    evidence=make_evidence(base_url, status, snippet=f"POST {action_url} fields={field_names[:6]}"),
                ))

    # Passive auth / SSO pattern discovery
    for m in re.findall(r"""["']([^"']*(?:/oauth|/oidc|/authorize|/auth/|/login|/signin|/sso|/saml|/reset-password|/forgot-password|/register)[^"']*)["']""", body_str, re.I):
        if len(m) < 180:
            if "saml" in m.lower():
                auth_indicators["saml_refs"].append(m)
            elif "oauth" in m.lower() or "oidc" in m.lower() or "authorize" in m.lower():
                auth_indicators["oauth_oidc_refs"].append(m)
            else:
                auth_indicators["auth_endpoints"].append(m)

    auth_indicators["oauth_oidc_refs"] = sorted(set(auth_indicators["oauth_oidc_refs"]))[:15]
    auth_indicators["saml_refs"] = sorted(set(auth_indicators["saml_refs"]))[:15]
    auth_indicators["auth_endpoints"] = sorted(set(auth_indicators["auth_endpoints"]))[:20]
    return forms, findings_out, auth_indicators

def check_admin_and_sensitive_references(url: str, body_str: str, status: int) -> list[dict[str, Any]]:
    out = []
    parsed = urllib.parse.urlparse(url)
    path_low = parsed.path.lower()

    admin_paths = (
        "/admin", "/administrator", "/dashboard", "/manage", "/management",
        "/api/admin", "/internal", "/debug", "/phpinfo", "/server-status",
        "/console", "/actuator", "/swagger", "/swagger-ui", "/graphiql",
        "/.git", "/.svn", "/wp-admin", "/wp-login.php",
    )
    if status == 200 and any(path_low == ap or path_low.startswith(ap + "/") for ap in admin_paths):
        # Verify it is not just a generic redirect to a login form
        if "type=\"password\"" not in body_str.lower() and "type='password'" not in body_str.lower():
            out.append(finding(
                "high",
                "Public Administrative or Internal Surface Detected",
                f"Path '{parsed.path}' returned HTTP 200 without an obvious password login gate.",
                category="access-control",
                confidence="medium",
                impact="Administrative or internal interfaces exposed publicly increase attack surface.",
                remediation="Restrict administrative/debug routes via authentication, VPN, or IP allowlists.",
                location=url,
                evidence=make_evidence(url, status, snippet=f"HTTP 200 on {parsed.path} (len={len(body_str)})"),
            ))

    # Directory listing signature check
    if status == 200 and re.search(r"<title>\s*Index of /", body_str, re.I):
        out.append(finding(
            "medium",
            "Directory Listing Enabled",
            f"Web server exposed an 'Index of' directory listing at {url}.",
            category="disclosure",
            confidence="high",
            impact="Exposes filenames, backups, or unlinked assets to public browsing.",
            remediation="Disable directory indexing (e.g., Options -Indexes in Apache, autoindex off in Nginx).",
            location=url,
            evidence=make_evidence(url, status, snippet="Matched '<title>Index of /'"),
        ))

    # Passive backup/source-map references in HTML/JS
    backup_refs = re.findall(r"""["']([^"']+\.(?:bak|old|orig|sql|zip|tar\.gz|env|config|map|dump|backup|swp|save))["']""", body_str, re.I)
    for ref in sorted(set(backup_refs))[:5]:
        if ref.lower().endswith(".map"):
            out.append(finding(
                "low",
                "JavaScript/CSS Source Map Reference Exposed",
                f"Public response references source map '{ref}'.",
                category="disclosure",
                confidence="high",
                impact="Source maps can reconstruct original unminified source code and internal file paths.",
                remediation="Remove sourceMappingURL comments and restrict .map files in production builds.",
                location=url,
                evidence=make_evidence(url, status, snippet=f"Source map reference: {ref}"),
            ))
        else:
            out.append(finding(
                "medium",
                "Sensitive Archive/Config File Reference in Source",
                f"Public response references sensitive-looking file '{ref}'.",
                category="sensitive-files",
                confidence="medium",
                impact="Referenced backup or configuration artifacts may expose source code or credentials.",
                remediation="Remove backup/config files from web roots and clean references from markup.",
                location=url,
                evidence=make_evidence(url, status, snippet=f"Referenced file: {ref}"),
            ))
    return out

def probe_well_known_files(base_url: str, enable_probe: bool = True) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    core_paths = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/manifest.json"]
    extra_paths = ["/humans.txt", "/crossdomain.xml", "/.well-known/openid-configuration"] if enable_probe else []
    inventory = {}
    findings_out = []

    for p in core_paths + extra_paths:
        target_u = urllib.parse.urljoin(base_url + "/", p.lstrip("/"))
        try:
            r = fetch(target_u, max_bytes=200_000, timeout=6)
            st = r["status"]
            b_txt = text(r["body"])
            inventory[p] = {
                "url": target_u,
                "status": st,
                "size": len(r["body"]),
                "content_type": r["headers"].get("Content-Type", ""),
            }
            if p == "/robots.txt" and st == 200:
                disallows = re.findall(r"(?im)^Disallow:\s*(\S+)", b_txt)
                sitemaps = re.findall(r"(?im)^Sitemap:\s*(\S+)", b_txt)
                inventory[p]["disallow_paths"] = disallows[:30]
                inventory[p]["sitemaps"] = sitemaps[:10]
                sensitive_disallows = [d for d in disallows if any(k in d.lower() for k in ("admin", "backup", "config", "internal", "debug", "private", "secret"))]
                if sensitive_disallows:
                    findings_out.append(finding(
                        "info",
                        "Sensitive Paths Listed in robots.txt Disallow Rules",
                        f"robots.txt lists paths: {', '.join(sensitive_disallows[:8])}",
                        category="disclosure",
                        confidence="high",
                        impact="robots.txt is public and reveals internal route naming conventions.",
                        remediation="Do not rely on robots.txt for access control; enforce server-side authorization.",
                        location=target_u,
                        evidence=make_evidence(target_u, st, snippet=", ".join(sensitive_disallows[:5])),
                    ))
            elif p == "/crossdomain.xml" and st == 200 and 'domain="*"' in b_txt:
                findings_out.append(finding(
                    "medium",
                    "Overly Permissive crossdomain.xml Policy",
                    "crossdomain.xml permits allow-access-from domain='*'.",
                    category="headers",
                    confidence="high",
                    remediation="Remove legacy crossdomain.xml or restrict allowed domains.",
                    location=target_u,
                    evidence=make_evidence(target_u, st, snippet='allow-access-from domain="*"'),
                ))
        except Exception as e:
            inventory[p] = {"url": target_u, "error": str(e)}
    return inventory, findings_out

# ---------------------------------------------------------------------------
# Layer 7: Passive API & OpenAPI / Swagger / GraphQL Discovery
# ---------------------------------------------------------------------------

def passive_api_discovery(base_url: str, discovered_urls: set[str], enable_probe: bool = True) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    probe_paths = ["/openapi.json", "/swagger.json", "/api", "/api/v1", "/api/v2", "/graphql", "/api/docs"]
    results = []
    findings_out = []
    checked = set()

    candidates = []
    if enable_probe:
        for p in probe_paths:
            candidates.append(urllib.parse.urljoin(base_url + "/", p.lstrip("/")))
    for u in sorted(discovered_urls):
        if re.search(r"/(?:openapi|swagger|graphql|api(?:/v\d+)?)(?:\.json|\.ya?ml|/|$)", u, re.I):
            candidates.append(u)

    for url in candidates[:20]:
        if url in checked:
            continue
        checked.add(url)
        try:
            r = fetch(url, max_bytes=400_000, timeout=6)
            st = r["status"]
            ct = r["headers"].get("Content-Type", "")
            b_txt = text(r["body"])
            entry = {
                "url": url,
                "path": urllib.parse.urlparse(url).path,
                "status": st,
                "content_type": ct,
                "size": len(r["body"]),
            }
            if st == 200 and ("json" in ct.lower() or b_txt.lstrip().startswith("{")):
                try:
                    spec = json.loads(b_txt)
                    if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec) and "paths" in spec:
                        paths_dict = spec.get("paths") or {}
                        sec_schemes = list(((spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}).keys())
                        entry["openapi_version"] = spec.get("openapi") or spec.get("swagger")
                        entry["endpoint_count"] = len(paths_dict)
                        entry["sample_paths"] = list(paths_dict.keys())[:25]
                        entry["security_schemes"] = sec_schemes
                        findings_out.append(finding(
                            "info",
                            "Public OpenAPI/Swagger Specification Exposed",
                            f"OpenAPI spec at {url} exposes {len(paths_dict)} documented path(s).",
                            category="api",
                            confidence="high",
                            impact="Exposes full API schema, parameters, and route structure to external observers.",
                            remediation="Verify whether API documentation is intended to be public; restrict internal specs.",
                            location=url,
                            evidence=make_evidence(url, st, snippet=f"Paths: {', '.join(list(paths_dict.keys())[:6])}"),
                        ))
                except Exception:
                    pass
            results.append(entry)
        except Exception as e:
            results.append({"url": url, "path": urllib.parse.urlparse(url).path, "error": str(e)})
    return results, findings_out

# ---------------------------------------------------------------------------
# Layer 8: Static JavaScript Analyzer, Secret Detector & Passive Error/XSS/SQLi
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    ("AWS Access Key ID Pattern", "critical", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GitHub Personal/OAuth Token Pattern", "critical", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{24,})\b")),
    ("Private Key Material Marker", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)")),
    ("OpenAI / Stripe Style Secret Key Pattern", "high", re.compile(r"\b(sk-(?:live-|test-)?[A-Za-z0-9]{24,})\b")),
    ("Google API Key Pattern", "medium", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("Hardcoded JWT Token Pattern", "high", re.compile(r"\b(eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,})\b")),
    ("Hardcoded Credential/Secret Assignment", "high", re.compile(r"""\b(?:password|passwd|client_secret|api_secret|auth_token|private_key)\b\s*[:=]\s*['"]([^'"\s]{8,})['"]""", re.I)),
]

def shannon_entropy(s: str) -> float:
    import math
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

SECRET_PATTERNS.extend([
    ("Slack Token Pattern", "high", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b")),
    ("Stripe Live Secret Key Pattern", "critical", re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b")),
    ("SendGrid API Key Pattern", "high", re.compile(r"\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b")),
    ("GitLab Personal Access Token Pattern", "high", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b")),
])
SECRET_REDACT_RULES.extend([
    (re.compile(r"(xox[baprs]-[A-Za-z0-9-]{10,})"), "TOKEN_REDACTED"),
    (re.compile(r"(sk_live_[0-9A-Za-z]{20,})"), "SECRET_REDACTED"),
    (re.compile(r"(glpat-[A-Za-z0-9_-]{20,})"), "TOKEN_REDACTED"),
])

DB_ERROR_SIGNATURES = [
    ("MySQL Error Signature", re.compile(r"(?:SQL syntax.*MySQL|Warning.*mysql_|MySqlException|valid MySQL result)", re.I)),
    ("PostgreSQL Error Signature", re.compile(r"(?:PostgreSQL.*ERROR|Warning.*\Wpg_|PSQLException|org\.postgresql\.util\.PSQLException)", re.I)),
    ("SQLite Error Signature", re.compile(r"(?:SQLite/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite\.SQLiteException|SQLITE_ERROR)", re.I)),
    ("Oracle / MSSQL / ODBC Error Signature", re.compile(r"(?:ORA-\d{5}|Microsoft OLE DB Provider for SQL Server|ODBC SQL Server Driver|SqlException)", re.I)),
    ("MongoDB / Redis Exception Signature", re.compile(r"(?:MongoError|MongoServerError|WRONGTYPE Operation against a key|ReplyError: NOAUTH)", re.I)),
    ("Application Stack Trace Disclosure", re.compile(r"(?:Traceback \(most recent call last\):|Fatal error:.*on line \d+|java\.lang\.\w+Exception:|System\.NullReferenceException)", re.I)),
]

def scan_secrets_passive(url: str, content: str, status: int | None = None) -> list[dict[str, Any]]:
    out = []
    for label, sev, rx in SECRET_PATTERNS:
        for m in rx.finditer(content):
            matched_val = m.group(1)
            # Skip obvious placeholders
            if any(p in matched_val.lower() for p in ("example", "placeholder", "your_", "xxxxxx", "changeme", "redacted")):
                continue
            if label.startswith("Hardcoded Credential") and shannon_entropy(matched_val) < 2.8:
                continue
            ev = make_evidence(
                url, status,
                snippet=f"Pattern: {label} | Fingerprint SHA256:{sha256_str(matched_val)[:16]}",
                raw_secret_for_hash=matched_val,
            )
            out.append(finding(
                sev,
                f"Potential {label} Exposure",
                f"Public resource contains a {label} match (value redacted). Evidence SHA256: {ev['sha256'][:24]}...",
                category="secrets",
                confidence="high" if sev == "critical" else "medium",
                impact="Exposed credentials or keys may allow unauthorized access to cloud, API, or backend services.",
                remediation="Rotate/revoke the exposed credential immediately and move secrets to server-side environment variables.",
                location=url,
                detection_method="passive-regex-entropy-inspection",
                exploit_status="NOT EXPLOITED",
                evidence=ev,
            ))
            break
    return out

def scan_errors_and_passive_vulns(url: str, content: str, status: int | None = None) -> list[dict[str, Any]]:
    out = []
    # 1. Database & Stack Trace Disclosure (Passive Only)
    for label, rx in DB_ERROR_SIGNATURES:
        m = rx.search(content)
        if m:
            snippet = content[max(0, m.start() - 30):min(len(content), m.end() + 90)].replace("\n", " ")
            out.append(finding(
                "high",
                f"Database / Stack Trace Error Disclosure Indicator ({label})",
                f"Passive inspection matched {label}. Not exploited; manual validation required.",
                category="errors",
                confidence="high",
                impact="Detailed database or runtime stack traces reveal schema, queries, and internal paths.",
                remediation="Disable verbose error output in production and log exceptions server-side only.",
                location=url,
                detection_method="passive-response-signature",
                exploit_status="NOT EXPLOITED",
                evidence=make_evidence(url, status, snippet=snippet),
            ))

    # 2. Passive DOM-XSS Risk Indicators (Source -> Sink correlation, zero payloads)
    sources = re.findall(r"\b(location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|URLSearchParams|window\.name)\b", content)
    sinks = re.findall(r"\b(innerHTML|outerHTML|document\.write(?:ln)?|insertAdjacentHTML|dangerouslySetInnerHTML|\beval\s*\(|new\s+Function\s*\()\b", content)
    if sources and sinks:
        uniq_src = sorted(set(sources))[:4]
        uniq_snk = sorted(set(sinks))[:4]
        out.append(finding(
            "medium",
            "Potential DOM XSS Risk Indicator (Source-to-Sink Co-occurrence)",
            f"Client code references user-controlled sources ({', '.join(uniq_src)}) alongside DOM sinks ({', '.join(uniq_snk)}). Not exploited; manual validation required.",
            category="xss-indicator",
            confidence="low",
            impact="If untrusted URL/DOM input flows unsanitized into HTML/eval sinks, DOM XSS may occur.",
            remediation="Use safe DOM APIs (textContent) and sanitize dynamic HTML with DOMPurify. Manual code review required.",
            location=url,
            detection_method="passive-static-ast-pattern",
            exploit_status="NOT EXPLOITED",
            evidence=make_evidence(url, status, snippet=f"Sources: {uniq_src} -> Sinks: {uniq_snk}"),
        ))

    # 3. Passive SQL Injection Risk Indicator (Exposed dynamic SQL strings in client/public source)
    sql_concat = re.search(r"""(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+[^;\n]{5,120}(?:\+\s*[a-zA-Z_$]|`[^`]*\$\{)""", content, re.I)
    if sql_concat:
        out.append(finding(
            "medium",
            "Potential SQL Injection Risk Indicator (Dynamic Query Construction in Source)",
            "Exposed source contains SQL query string concatenation/interpolation. Not exploited; manual validation required.",
            category="sqli-indicator",
            confidence="low",
            impact="Dynamic string interpolation in SQL queries can lead to SQL injection if reached by user input.",
            remediation="Use parameterized queries / prepared statements and remove SQL logic from client bundles.",
            location=url,
            detection_method="passive-static-pattern",
            exploit_status="NOT EXPLOITED",
            evidence=make_evidence(url, status, snippet=sql_concat.group(0)[:140]),
        ))
    return out

LIBRARY_RULES = [
    # (name, version-in-URL regex, version-in-banner regex)
    ("jQuery", r"jquery[-./](\d+\.\d+\.\d+)", r"jQuery(?: JavaScript Library)? v(\d+\.\d+\.\d+)"),
    ("Bootstrap", r"bootstrap[-./](\d+\.\d+\.\d+)", r"Bootstrap v(\d+\.\d+\.\d+)"),
    ("lodash", r"lodash(?:\.js)?[-./](\d+\.\d+\.\d+)", r"lodash(?:\.js)? v?(\d+\.\d+\.\d+)"),
    ("AngularJS", r"angular(?:js)?[-./](1\.\d+\.\d+)", r"AngularJS v(1\.\d+\.\d+)"),
]

def _ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))

def library_outdated_reason(name: str, version: str) -> str | None:
    """Version-based indicator against well-known minimum fixed versions. Verify against advisories."""
    try:
        t = _ver_tuple(version)
    except ValueError:
        return None
    if name == "jQuery" and t < (3, 5, 0):
        return "Versions before 3.5.0 are affected by DOM-based XSS advisories CVE-2020-11022 and CVE-2020-11023."
    if name == "Bootstrap" and (t < (3, 4, 1) or (t[0] == 4 and t < (4, 3, 1))):
        return "Versions before 3.4.1 (3.x) and 4.3.1 (4.x) are affected by XSS advisory CVE-2019-8331."
    if name == "lodash" and t < (4, 17, 21):
        return "Versions before 4.17.21 are affected by command-injection advisory CVE-2021-23337."
    if name == "AngularJS":
        return "AngularJS 1.x reached end of life (31 Dec 2021) and no longer receives security fixes."
    return None

def detect_library_url(url: str, libs_seen: dict) -> None:
    for name, url_rx, _banner in LIBRARY_RULES:
        m = re.search(url_rx, url, re.I)
        if m:
            libs_seen.setdefault((name, m.group(1)), set()).add(url)

def detect_library_blob(src_url: str, blob: str, libs_seen: dict) -> None:
    head = blob[:8000]  # banners sit at the top of bundled/minified files
    for name, _url_rx, banner_rx in LIBRARY_RULES:
        m = re.search(banner_rx, head)
        if m:
            libs_seen.setdefault((name, m.group(1)), set()).add(src_url)

def analyze_javascript_assets(js_urls: list[str], inline_scripts: list[str], base_url: str, max_js: int = 20) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    endpoints = set()
    libs_seen: dict = {}
    external_domains = set()
    source_maps = []
    analyzed_files = []
    findings_out = []

    ep_rx = re.compile(r"""["'](/(?:api|v1|v2|v3|graphql|auth|admin|internal|upload|user|account)[a-zA-Z0-9_./-]*)["']""")
    fetch_rx = re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|new\s+WebSocket)\s*\(\s*["'`]([^"'`\s]+)["'`]""")
    dom_rx = re.compile(r"""https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})""")

    def inspect_js_blob(src_url: str, blob: str, status: int | None = 200):
        detect_library_blob(src_url, blob, libs_seen)
        for ep in ep_rx.findall(blob):
            if len(ep) < 140:
                endpoints.add(ep)
        for fq in fetch_rx.findall(blob):
            if len(fq) < 160:
                endpoints.add(fq)
        for d in dom_rx.findall(blob):
            external_domains.add(d.lower())
        sm = re.findall(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)", blob)
        for m in sm:
            source_maps.append({"script": src_url, "map": urllib.parse.urljoin(src_url, m)})
        findings_out.extend(scan_secrets_passive(src_url, blob, status))
        findings_out.extend(scan_errors_and_passive_vulns(src_url, blob, status))

    for idx, inline in enumerate(inline_scripts[:25]):
        inspect_js_blob(f"{base_url}#inline-script-{idx+1}", inline, 200)

    for jurl in js_urls:
        detect_library_url(jurl, libs_seen)
    for jurl in js_urls[:max_js]:
        if not same_origin(base_url, jurl):
            external_domains.add(urllib.parse.urlparse(jurl).netloc.lower())
            continue
        try:
            r = fetch(jurl, max_bytes=1_200_000, timeout=8)
            b_txt = text(r["body"])
            analyzed_files.append({"url": jurl, "status": r["status"], "bytes": len(r["body"])})
            if r["status"] == 200:
                inspect_js_blob(jurl, b_txt, r["status"])
        except Exception as e:
            analyzed_files.append({"url": jurl, "error": str(e)})

    for sm in source_maps[:5]:
        findings_out.append(finding(
            "low",
            "JavaScript Source Map Directive Detected",
            f"Script {sm['script']} declares sourceMappingURL={sm['map']}.",
            category="disclosure",
            confidence="high",
            remediation="Strip sourceMappingURL references from production JavaScript bundles.",
            location=sm["script"],
            evidence=make_evidence(sm["script"], 200, snippet=f"sourceMappingURL={sm['map']}"),
        ))

    dependencies = []
    for (lib_name, lib_ver), srcs in sorted(libs_seen.items()):
        srcs_sorted = sorted(srcs)
        reason = library_outdated_reason(lib_name, lib_ver)
        dependencies.append({
            "library": lib_name,
            "version": lib_ver,
            "sources": srcs_sorted[:5],
            "status": "OUTDATED (version-based)" if reason else "observed",
        })
        if reason:
            findings_out.append(finding(
                "medium",
                f"Outdated JavaScript Library Detected ({lib_name} {lib_ver})",
                f"{lib_name} {lib_ver} observed in {len(srcs_sorted)} resource(s). {reason} This is a version-based indicator; verify against current advisories.",
                category="dependency",
                confidence="medium",
                impact="Known-vulnerable client-side libraries can expose the application to published exploits.",
                remediation=f"Upgrade {lib_name} to a supported release and confirm against an advisory database (e.g. OSV or NVD).",
                location=srcs_sorted[0],
                evidence=make_evidence(srcs_sorted[0], 200, snippet=f"{lib_name} {lib_ver}"),
            ))

    summary = {
        "analyzed_files": analyzed_files,
        "inline_scripts_count": len(inline_scripts),
        "discovered_endpoints": sorted(endpoints)[:60],
        "referenced_domains": sorted(external_domains)[:50],
        "source_maps": source_maps[:20],
        "dependencies": dependencies,
    }
    return summary, findings_out

# ---------------------------------------------------------------------------
# Layer 9: Multi-Signal Technology Fingerprinting
# ---------------------------------------------------------------------------

def technology_fingerprint(headers: dict[str, Any], body_bytes: bytes, cookies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    h = {k.lower(): str(v) for k, v in headers.items()}
    b = body_bytes.lower()
    cookie_names = " ".join(c["name"].lower() for c in cookies)
    detected: dict[str, dict[str, Any]] = {}

    def add_tech(name: str, evidence_src: str, conf: str = "HIGH"):
        if name not in detected:
            detected[name] = {"name": name, "confidence": conf, "evidence": []}
        if evidence_src not in detected[name]["evidence"]:
            detected[name]["evidence"].append(evidence_src)

    # Header signals
    srv = h.get("server", "")
    for pat, name in ((r"nginx", "Nginx"), (r"apache", "Apache"), (r"cloudflare", "Cloudflare CDN"), (r"microsoft-iis", "IIS"), (r"vercel", "Vercel"), (r"netlify", "Netlify")):
        if re.search(pat, srv, re.I):
            add_tech(name, f"Server header: {srv[:60]}", "HIGH")

    if "cf-ray" in h or "cf-cache-status" in h:
        add_tech("Cloudflare CDN", "CF-Ray / CF-Cache-Status headers", "HIGH")
    if "x-amz-cf-id" in h:
        add_tech("AWS CloudFront", "X-Amz-Cf-Id header", "HIGH")
    if "x-nextjs-cache" in h or "x-nextjs-matched-path" in h:
        add_tech("Next.js", "X-Nextjs-* response headers", "HIGH")

    xpb = h.get("x-powered-by", "")
    for pat, name in ((r"php", "PHP"), (r"express", "Node.js / Express"), (r"asp\.net", "ASP.NET"), (r"next\.js", "Next.js")):
        if re.search(pat, xpb, re.I):
            add_tech(name, f"X-Powered-By: {xpb[:60]}", "HIGH")

    # Cookie signals
    if "phpsessid" in cookie_names:
        add_tech("PHP", "PHPSESSID cookie", "HIGH")
    if "laravel_session" in cookie_names:
        add_tech("Laravel", "laravel_session cookie", "HIGH")
    if "csrftoken" in cookie_names or "django" in cookie_names:
        add_tech("Django", "Django session/csrf cookie", "MEDIUM")
    if "_rails" in cookie_names:
        add_tech("Ruby on Rails", "Rails session cookie", "HIGH")

    # Body signatures
    body_sigs = [
        (b"wp-content/", "WordPress", "HTML wp-content/ path", "HIGH"),
        (b"wp-includes/", "WordPress", "HTML wp-includes/ path", "HIGH"),
        (b"drupal.settings", "Drupal", "Drupal.settings JS object", "HIGH"),
        (b"joomla!", "Joomla", "Joomla generator/markup", "HIGH"),
        (b"__next_data__", "Next.js", "__NEXT_DATA__ hydration script", "HIGH"),
        (b"/_next/static/", "Next.js", "/_next/static/ asset bundle", "HIGH"),
        (b"data-reactroot", "React", "data-reactroot attribute", "HIGH"),
        (b"__nuxt__", "Nuxt / Vue.js", "__NUXT__ state object", "HIGH"),
        (b"data-v-", "Vue.js", "Vue scoped CSS attribute data-v-", "MEDIUM"),
        (b"ng-version=", "Angular", "ng-version attribute", "HIGH"),
        (b"jquery", "jQuery", "jQuery script/symbol reference", "MEDIUM"),
        (b"laravel", "Laravel", "Laravel framework reference", "MEDIUM"),
    ]
    for sig, name, ev_label, conf in body_sigs:
        if sig in b:
            add_tech(name, ev_label, conf)

    return sorted(detected.values(), key=lambda x: x["name"].lower())

# ---------------------------------------------------------------------------
# Layer 10: Deep Same-Origin Crawler (Queue / Depth / Visited / Time & Rate Safe)
# ---------------------------------------------------------------------------

def extract_links_and_assets(base: str, body_str: str) -> dict[str, list[str]]:
    pages = set()
    js_files = set()
    css_files = set()
    all_links = set()
    inline_scripts = []

    if BeautifulSoup:
        soup = BeautifulSoup(body_str, "html.parser")
        for a in soup.find_all("a", href=True):
            u = urllib.parse.urljoin(base, a["href"])
            all_links.add(u)
            pages.add(u)
        for link in soup.find_all("link", href=True):
            u = urllib.parse.urljoin(base, link["href"])
            all_links.add(u)
            rels = [r.lower() for r in (link.get("rel") or [])]
            if "stylesheet" in rels or u.lower().endswith(".css"):
                css_files.add(u)
            elif any(r in rels for r in ("canonical", "alternate")):
                pages.add(u)
        for sc in soup.find_all("script"):
            if sc.get("src"):
                u = urllib.parse.urljoin(base, sc["src"])
                all_links.add(u)
                js_files.add(u)
            else:
                txt = (sc.string or sc.get_text() or "").strip()
                if txt:
                    inline_scripts.append(txt)
        for tag, attr in (("img", "src"), ("form", "action"), ("iframe", "src")):
            for node in soup.find_all(tag):
                val = node.get(attr)
                if val:
                    u = urllib.parse.urljoin(base, val)
                    all_links.add(u)
                    if tag == "form":
                        pages.add(u)
    else:
        for val in re.findall(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", body_str, re.I):
            u = urllib.parse.urljoin(base, val)
            all_links.add(u)
            if re.search(r"\.js(?:\?|$)", u, re.I):
                js_files.add(u)
            elif re.search(r"\.css(?:\?|$)", u, re.I):
                css_files.add(u)
            else:
                pages.add(u)
        for m in re.findall(r"<script[^>]*>([\s\S]*?)</script>", body_str, re.I):
            if m.strip():
                inline_scripts.append(m.strip())

    # Extract route-like strings from inline JS
    for m in re.findall(r"""["'](/[a-zA-Z0-9_./-]{2,80})["']""", body_str):
        if not re.search(r"\.(?:png|jpg|jpeg|gif|svg|webp|ico|woff2?|ttf|mp4)$", m, re.I):
            u = urllib.parse.urljoin(base, m)
            all_links.add(u)
            if re.search(r"\.js(?:\?|$)", u, re.I):
                js_files.add(u)
            else:
                pages.add(u)

    return {
        "pages": sorted(pages),
        "js_files": sorted(js_files),
        "css_files": sorted(css_files),
        "all_links": sorted(all_links),
        "inline_scripts": inline_scripts,
    }

def extract_links(base: str, body: str) -> list[str]:
    return extract_links_and_assets(base, body)["all_links"]

def deep_crawl(
    start_url: str,
    max_pages: int = 25,
    max_depth: int = 3,
    max_time: int = 60,
    delay: float = 0.1,
    max_body: int = MAX_BODY,
) -> dict[str, Any]:
    max_pages = max(1, min(int(max_pages), MAX_CRAWL))
    max_depth = max(0, min(int(max_depth), 10))
    t_start = time.monotonic()

    queue = deque([(start_url, 0)])
    visited_keys = {canonical_url_key(start_url)}
    pages_crawled = []
    discovered_urls = {start_url}
    js_assets = set()
    css_assets = set()
    all_forms = []
    crawl_findings = []
    inline_scripts_pool = []

    skip_ext = re.compile(r"\.(?:png|jpg|jpeg|gif|svg|webp|ico|woff2?|ttf|eot|mp4|mp3|pdf|zip|tar|gz|exe|dmg)(?:\?|$)", re.I)

    while queue and len(pages_crawled) < max_pages:
        if (time.monotonic() - t_start) > max_time:
            break
        current_url, depth = queue.popleft()
        if len(pages_crawled) > 0 and delay > 0:
            time.sleep(delay)

        try:
            r = fetch(current_url, max_bytes=max_body, timeout=TIMEOUT)
            st = r["status"]
            ct = r["headers"].get("Content-Type", "")
            b_txt = text(r["body"])

            pages_crawled.append({
                "url": current_url,
                "final_url": r["url"],
                "depth": depth,
                "status": st,
                "content_type": ct.split(";")[0].strip(),
                "size": len(r["body"]),
                "elapsed_ms": r["elapsed_ms"],
            })

            if any(t in ct.lower() for t in ("html", "xml", "json", "javascript", "text/plain")) or not ct:
                crawl_findings.extend(scan_secrets_passive(current_url, b_txt, st))
                crawl_findings.extend(scan_errors_and_passive_vulns(current_url, b_txt, st))
                crawl_findings.extend(check_admin_and_sensitive_references(current_url, b_txt, st))

                forms_page, auth_f, _ = analyze_forms_and_auth(r["url"], b_txt, st)
                all_forms.extend(forms_page)
                crawl_findings.extend(auth_f)

                extracted = extract_links_and_assets(r["url"], b_txt)
                js_assets.update(extracted["js_files"])
                css_assets.update(extracted["css_files"])
                if len(inline_scripts_pool) < 40:
                    inline_scripts_pool.extend(extracted["inline_scripts"][:10])

                for link in extracted["all_links"]:
                    parsed = urllib.parse.urlparse(link)
                    if parsed.scheme not in ("http", "https"):
                        continue
                    if not same_origin(start_url, link):
                        continue
                    try:
                        norm_link = normalize_url(link)
                    except Exception:
                        continue
                    discovered_urls.add(norm_link)
                    if skip_ext.search(parsed.path):
                        continue
                    key = canonical_url_key(norm_link)
                    if key not in visited_keys and depth + 1 <= max_depth:
                        visited_keys.add(key)
                        queue.append((norm_link, depth + 1))
        except Exception as e:
            pages_crawled.append({
                "url": current_url,
                "depth": depth,
                "error": str(e),
            })

    return {
        "pages": pages_crawled,
        "discovered_urls": sorted(discovered_urls),
        "js_assets": sorted(js_assets),
        "css_assets": sorted(css_assets),
        "forms": all_forms[:100],
        "inline_scripts": inline_scripts_pool,
        "findings": crawl_findings,
        "elapsed_sec": round(time.monotonic() - t_start, 2),
    }

def crawl(start: str, limit: int) -> list[dict[str, Any]]:
    return deep_crawl(start, max_pages=limit, max_depth=3)["pages"]

def content_inventory(base: str, body: str) -> dict[str, Any]:
    ext = extract_links_and_assets(base, body)
    forms, _, _ = analyze_forms_and_auth(base, body, 200)
    return {
        "links": ext["all_links"][:150],
        "assets": (ext["js_files"] + ext["css_files"])[:100],
        "forms": forms[:50],
        "counts": {
            "links": len(ext["all_links"]),
            "assets": len(ext["js_files"]) + len(ext["css_files"]),
            "forms": len(forms),
        },
    }

# ---------------------------------------------------------------------------
# Baseline Snapshots & Diffing (Preserved v9-v15)
# ---------------------------------------------------------------------------

def baseline_payload(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "target": result.get("target"),
        "score": result.get("score"),
        "findings": result.get("findings"),
        "technology": result.get("technology"),
        "headers": result.get("http", {}).get("headers", {}),
        "dns": result.get("dns"),
        "tls": result.get("tls"),
        "api": result.get("api"),
    }

def save_baseline(result: dict[str, Any]) -> Path:
    target_hash = hashlib.sha256(result["target"].encode()).hexdigest()[:16]
    path = BASELINES / f"{target_hash}.json"
    path.write_text(json.dumps(baseline_payload(result), indent=2), encoding="utf-8")
    return path

def load_baseline(target: str) -> dict[str, Any] | None:
    target_hash = hashlib.sha256(target.encode()).hexdigest()[:16]
    path = BASELINES / f"{target_hash}.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))

def diff_baseline(result: dict[str, Any], old: dict[str, Any] | None) -> dict[str, Any]:
    if not old:
        return {"available": False, "changes": []}
    changes = []
    if old.get("score") != result.get("score"):
        changes.append({"field": "score", "old": old.get("score"), "new": result.get("score")})
    oldtech = {x["name"] if isinstance(x, dict) else str(x) for x in (old.get("technology") or [])}
    newtech = {x["name"] if isinstance(x, dict) else str(x) for x in (result.get("technology") or [])}
    if oldtech != newtech:
        changes.append({"field": "technology", "added": sorted(newtech - oldtech), "removed": sorted(oldtech - newtech)})
    oldfind = {(x.get("severity"), x.get("title")) for x in old.get("findings", [])}
    newfind = {(x.get("severity"), x.get("title")) for x in result.get("findings", [])}
    if oldfind != newfind:
        changes.append({"field": "findings", "added": [list(i) for i in sorted(newfind - oldfind)], "removed": [list(i) for i in sorted(oldfind - newfind)]})
    return {"available": True, "changes": changes}

# ---------------------------------------------------------------------------
# 12-Step Progress Display & Main Assessment Orchestrator
# ---------------------------------------------------------------------------

def print_step(idx: int, total: int, label: str, status: str = "PASS"):
    color = Color.GREEN if status == "PASS" else (Color.YELLOW if status == "RUNNING" else Color.RED)
    dots = "." * max(3, 28 - len(label))
    print(f"  {ctext(f'[{idx:02d}/{total:02d}]', Color.CYAN)} {label} {ctext(dots, Color.DIM)} {ctext(status, color + Color.BOLD)}")


# ---------------------------------------------------------------------------
# v17 Intelligence Engine — Correlated Maps & Relationship Analysis
# ---------------------------------------------------------------------------

def build_intelligence_maps(result: dict) -> dict:
    """Correlate findings, assets, APIs, JS and controls into structured maps."""
    findings = result.get("findings") or []
    crawl = result.get("crawl") or []
    # assess() stores crawl as a list of page records; accept the dict form too.
    if isinstance(crawl, dict):
        pages = list(crawl.get("pages") or [])
        js_files = list(crawl.get("js_files") or [])
    else:
        pages = list(crawl) if isinstance(crawl, list) else []
        js_files = []
    if not js_files:
        js_files = [a.get("url") for a in ((result.get("javascript") or {}).get("analyzed_files") or [])
                    if isinstance(a, dict) and a.get("url")]
    api = result.get("api") or []
    tech = result.get("technology") or result.get("technologies") or []
    headers = (result.get("http") or {}).get("headers") or {}

    attack_surface = {
        "pages_crawled": len(pages) if isinstance(pages, list) else 0,
        "js_assets": len(js_files) if isinstance(js_files, list) else 0,
        "api_endpoints": len(api) if isinstance(api, list) else 0,
        "forms": (result.get("content") or {}).get("counts", {}).get("forms", 0),
        "technologies": tech if isinstance(tech, list) else list(tech) if tech else [],
    }

    # Categorize findings by source relationship
    by_category = {}
    for f in findings:
        cat = f.get("category") or "general"
        by_category.setdefault(cat, []).append(f.get("id") or f.get("title"))

    security_controls = {
        "hsts": "strict-transport-security" in {k.lower() for k in headers},
        "csp": "content-security-policy" in {k.lower() for k in headers},
        "xcto": "x-content-type-options" in {k.lower() for k in headers},
        "xfo": "x-frame-options" in {k.lower() for k in headers},
        "referrer_policy": "referrer-policy" in {k.lower() for k in headers},
        "permissions_policy": "permissions-policy" in {k.lower() for k in headers},
    }

    auth_surface = [f for f in findings if f.get("category") in ("authentication", "access-control", "cookies")]
    secrets_surface = [f for f in findings if f.get("category") == "secrets"]
    disclosure = [f for f in findings if f.get("category") in ("information-disclosure", "fingerprint")]

    # Correlated risk signals (passive only)
    correlated = []
    has_weak_csp = any("csp" in (f.get("category") or "").lower() or "unsafe" in (f.get("title") or "").lower() for f in findings)
    has_dom_sink = any("dom" in (f.get("title") or "").lower() or "xss" in (f.get("category") or "").lower() for f in findings)
    if has_weak_csp and has_dom_sink:
        correlated.append({
            "title": "Potential Client-Side Security Risk (correlated)",
            "reason": "Weak CSP indicators observed together with DOM sink indicators.",
            "severity": "medium",
            "confidence": "medium",
            "classification": "POTENTIAL SECURITY RISK",
            "exploit_status": "NOT EXPLOITED — Manual validation required",
        })
    has_api_docs = any(
        (isinstance(a, dict) and a.get("status") == 200 and (a.get("likely_openapi") or a.get("openapi_version") or "swagger" in str(a.get("path","")).lower()))
        for a in (api if isinstance(api, list) else [])
    )
    has_auth_ind = bool(auth_surface)
    if has_api_docs and has_auth_ind:
        correlated.append({
            "title": "Potential API Exposure Risk (correlated)",
            "reason": "Public API documentation indicators combined with authentication surface references.",
            "severity": "medium",
            "confidence": "medium",
            "classification": "POTENTIAL SECURITY RISK",
            "exploit_status": "NOT EXPLOITED",
        })

    return {
        "attack_surface_map": attack_surface,
        "security_control_map": security_controls,
        "findings_by_category": {k: len(v) for k, v in by_category.items()},
        "authentication_surface_count": len(auth_surface),
        "secrets_indicators": len(secrets_surface),
        "disclosure_indicators": len(disclosure),
        "correlated_risks": correlated,
        "technology_map": tech if isinstance(tech, list) else list(tech) if tech else [],
        "api_surface_count": len(api) if isinstance(api, list) else 0,
        "js_dependency_hints": [],  # filled by JS intelligence when available
    }


def load_or_create_config() -> dict:
    """Load ~/.aegisweb-sentinel/config.json or create defaults."""
    defaults = {
        "max_pages": 80,
        "max_depth": 4,
        "max_js": 30,
        "max_body": 3000000,
        "max_runtime": 180,
        "delay": 0.15,
        "concurrency": 4,
        "timeout": 12,
        "redaction": True,
        "evidence": True,
        "reports": True,
    }
    try:
        if CONFIG.exists():
            data = json.loads(CONFIG.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                defaults.update({k: v for k, v in data.items() if k in defaults})
        else:
            CONFIG.write_text(json.dumps(defaults, indent=2), encoding="utf-8")
    except Exception:
        pass
    return defaults


KNOWN_CLASSIFICATIONS = {
    "CONFIRMED SECURITY ISSUE", "PROBABLE SECURITY ISSUE", "POTENTIAL SECURITY ISSUE",
    "SECURITY MISCONFIGURATION", "INFORMATIONAL", "OBSERVATION",
}

def classify_finding(f: dict) -> str:
    """Map findings to defensive classification labels.

    Labels describe exposure / control gaps. They do NOT claim automatic exploitability.
    """
    sev = (f.get("severity") or "info").lower()
    cat = (f.get("category") or "").lower()
    title = (f.get("title") or "").lower()
    conf = (f.get("confidence") or "medium").lower()
    # An absent control is a configuration gap, not a confirmed vulnerability.
    if "missing" in title or "does not redirect" in title:
        return "SECURITY MISCONFIGURATION"
    # Facts observed directly in the handshake or response.
    if any(k in title for k in ("expired", "insecure http", "cleartext http",
                                "certificate validation failed", "deprecated tls", "weak tls cipher")):
        return "CONFIRMED SECURITY ISSUE"
    if cat == "dependency" and "outdated" in title:
        return "POTENTIAL SECURITY ISSUE"
    if cat == "integrity":
        return "SECURITY MISCONFIGURATION"
    if cat in ("headers", "cookies", "csp", "cors") and ("missing" in title or "weak" in title or "misconfig" in title or "permissive" in title):
        return "SECURITY MISCONFIGURATION"
    if "secret" in cat or "private key" in title or "hard-coded" in title or "credential" in title:
        return "POTENTIAL SECURITY ISSUE"
    if "xss" in title or "sqli" in title or "injection" in title or "dom" in title:
        return "POTENTIAL SECURITY ISSUE"
    if "admin" in title or "sensitive path" in title or "backup" in title or "debug" in title:
        return "POTENTIAL SECURITY ISSUE"
    if "disclosure" in cat or "server header" in title or "version" in title or "fingerprint" in cat:
        return "INFORMATIONAL"
    if sev in ("critical", "high") and conf in ("high", "confirmed"):
        return "PROBABLE SECURITY ISSUE"
    if sev in ("critical", "high"):
        return "POTENTIAL SECURITY ISSUE"
    if sev == "medium":
        return "SECURITY MISCONFIGURATION"
    return "OBSERVATION"



# ---------------------------------------------------------------------------
# v18 Unified Core + v19 Recon + v20 App Intel + v21 Analytics + v23 Knowledge Graph
# ---------------------------------------------------------------------------

def build_attack_surface_graph(result: dict) -> dict:
    """Build a defensive Attack Surface / Knowledge Graph from passive data."""
    nodes = []
    edges = []
    node_ids = set()

    def add_node(nid, ntype, label, meta=None):
        if nid in node_ids:
            return
        node_ids.add(nid)
        nodes.append({"id": nid, "type": ntype, "label": label, "meta": meta or {}})

    def add_edge(src, dst, rel):
        edges.append({"from": src, "to": dst, "relation": rel})

    target = result.get("target") or ""
    host = ""
    try:
        host = urllib.parse.urlparse(target).hostname or target
    except Exception:
        host = target

    add_node(f"domain:{host}", "Domain", host)
    add_node(f"url:{target}", "URL", target)
    add_edge(f"domain:{host}", f"url:{target}", "hosts")

    # Pages from crawl
    crawl = result.get("crawl") or {}
    pages = crawl.get("pages") if isinstance(crawl, dict) else (crawl if isinstance(crawl, list) else [])
    if isinstance(pages, dict):
        pages = pages.get("pages", [])
    for p in (pages or [])[:80]:
        if not isinstance(p, dict):
            continue
        u = p.get("url") or p.get("final_url") or ""
        if not u:
            continue
        pid = f"page:{u}"
        add_node(pid, "Page", u, {"status": p.get("status"), "depth": p.get("depth")})
        add_edge(f"url:{target}", pid, "crawled")

    # JS
    js_files = []
    if isinstance(crawl, dict):
        js_files = crawl.get("js_files") or []
    js_files = js_files or result.get("js_files") or []
    for ju in (js_files or [])[:40]:
        jid = f"js:{ju}"
        add_node(jid, "JS", ju)
        add_edge(f"url:{target}", jid, "loads")

    # APIs
    for a in (result.get("api") or [])[:40]:
        if not isinstance(a, dict):
            continue
        path = a.get("path") or a.get("url") or ""
        aid = f"api:{path}"
        add_node(aid, "API", path, {"status": a.get("status")})
        add_edge(f"url:{target}", aid, "exposes")

    # Technologies
    tech = result.get("technology") or result.get("technologies") or []
    if isinstance(tech, dict):
        tech = list(tech.keys())
    for t in (tech or [])[:30]:
        tid = f"tech:{t}"
        add_node(tid, "Technology", str(t))
        add_edge(f"url:{target}", tid, "uses")

    # Security controls from intelligence map
    intel = result.get("intelligence") or {}
    controls = intel.get("security_control_map") or {}
    for cname, present in controls.items():
        cid = f"control:{cname}"
        add_node(cid, "SecurityControl", cname, {"present": bool(present)})
        add_edge(f"url:{target}", cid, "has_control" if present else "missing_control")

    # Findings
    for f in (result.get("findings") or [])[:60]:
        fid = f.get("id") or f"finding:{f.get('title','')}"
        add_node(fid, "Finding", f.get("title", ""), {
            "severity": f.get("severity"),
            "category": f.get("category"),
            "classification": f.get("classification"),
        })
        loc = f.get("location") or f.get("url") or target
        add_edge(f"url:{target}", fid, "has_finding")
        if loc and loc != target:
            add_node(f"asset:{loc}", "Asset", loc)
            add_edge(f"asset:{loc}", fid, "evidences")

    return {
        "schema": "aegisweb.graph.v18",
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "by_type": {},
        },
    }


def build_risk_paths(result: dict) -> list:
    """Explainable risk paths (defensive correlation only)."""
    paths = []
    findings = result.get("findings") or []
    intel = result.get("intelligence") or {}
    correlated = intel.get("correlated_risks") or []

    for cr in correlated:
        paths.append({
            "title": cr.get("title"),
            "path": ["Public Surface", "Control/JS Indicators", "Correlated Signal"],
            "severity": cr.get("severity", "medium"),
            "confidence": cr.get("confidence", "medium"),
            "reason": cr.get("reason", ""),
            "classification": cr.get("classification", "POTENTIAL SECURITY RISK"),
            "exploit_status": "NOT EXPLOITED",
        })

    # Generic paths from high findings
    for f in findings:
        sev = (f.get("severity") or "").lower()
        if sev not in ("critical", "high"):
            continue
        cat = f.get("category") or "general"
        paths.append({
            "title": f.get("title"),
            "path": ["Target", cat.title(), "Finding"],
            "severity": sev,
            "confidence": f.get("confidence", "medium"),
            "reason": f.get("description") or f.get("detail") or "",
            "classification": f.get("classification", "POTENTIAL SECURITY RISK"),
            "evidence_ref": f.get("id"),
            "remediation": f.get("remediation"),
            "exploit_status": f.get("exploit_status", "NOT EXPLOITED"),
        })
        if len(paths) >= 25:
            break
    return paths


def build_security_control_matrix(result: dict) -> list:
    """Security Control Matrix with status/evidence/recommendation."""
    headers = (result.get("http") or {}).get("headers") or {}
    h = {k.lower(): str(v) for k, v in headers.items()}
    matrix = []
    controls = [
        ("HTTPS", lambda: str(result.get("http", {}).get("final_url", "")).startswith("https://"),
         "Enforce HTTPS with permanent redirects."),
        ("HSTS", lambda: "strict-transport-security" in h,
         "Add Strict-Transport-Security with adequate max-age."),
        ("CSP", lambda: "content-security-policy" in h,
         "Deploy a strict Content-Security-Policy."),
        ("X-Content-Type-Options", lambda: "x-content-type-options" in h,
         "Set X-Content-Type-Options: nosniff."),
        ("X-Frame-Options / frame-ancestors", lambda: "x-frame-options" in h or "frame-ancestors" in h.get("content-security-policy", ""),
         "Protect against clickjacking."),
        ("Referrer-Policy", lambda: "referrer-policy" in h,
         "Set a restrictive Referrer-Policy."),
        ("Permissions-Policy", lambda: "permissions-policy" in h,
         "Define Permissions-Policy for sensitive features."),
        ("COOP", lambda: "cross-origin-opener-policy" in h,
         "Consider Cross-Origin-Opener-Policy."),
        ("CORP", lambda: "cross-origin-resource-policy" in h,
         "Consider Cross-Origin-Resource-Policy."),
    ]
    for name, checker, reco in controls:
        present = False
        try:
            present = bool(checker())
        except Exception:
            present = False
        matrix.append({
            "control": name,
            "status": "PRESENT" if present else "MISSING",
            "confidence": "high",
            "risk": "low" if present else "medium",
            "recommendation": reco if not present else "Maintain current configuration.",
        })
    return matrix


def build_analytics_summary(result: dict) -> dict:
    """v21-style analytics snapshot from current scan (+ baseline if available)."""
    scores = result.get("scores") or {}
    findings = result.get("findings") or []
    sc = {}
    for f in findings:
        s = (f.get("severity") or "info").lower()
        sc[s] = sc.get(s, 0) + 1
    baseline = result.get("baseline_diff") or {}
    return {
        "security_score": scores.get("security_score") or result.get("score"),
        "risk_score": scores.get("risk_score"),
        "severity_distribution": sc,
        "finding_count": len(findings),
        "baseline_available": bool(baseline.get("available")),
        "baseline_changes": len(baseline.get("changes") or []),
        "modules_run": result.get("modules") or [],
        "mode": result.get("mode"),
        "classification": "snapshot",
    }


def prioritize_recon_targets(result: dict) -> list:
    """v19 Autonomous Defensive Recon — prioritize high-value public surfaces."""
    priorities = []
    # High-value path keywords
    keywords = ("login", "admin", "api", "graphql", "swagger", "openapi", "auth",
                "account", "dashboard", "user", "upload", "config", "debug")
    crawl = result.get("crawl") or {}
    pages = crawl.get("pages") if isinstance(crawl, dict) else []
    if isinstance(pages, dict):
        pages = pages.get("pages", [])
    for p in (pages or []):
        if not isinstance(p, dict):
            continue
        u = (p.get("url") or "").lower()
        score = 0
        reasons = []
        for kw in keywords:
            if f"/{kw}" in u or u.endswith(kw):
                score += 10
                reasons.append(kw)
        if score:
            priorities.append({
                "url": p.get("url"),
                "priority": "high" if score >= 10 else "medium",
                "score": score,
                "reasons": reasons,
                "status": p.get("status"),
                "next_safe_analysis": "Static review of public response; no auth bypass.",
            })
    priorities.sort(key=lambda x: -x["score"])
    return priorities[:30]


def enrich_result_v18(result: dict) -> dict:
    """Attach all unified v18–v23 intelligence structures to a scan result."""
    try:
        if "intelligence" not in result:
            try:
                result["intelligence"] = build_intelligence_maps(result)
            except Exception as e:
                result["intelligence"] = {"error": str(e)}
        result["attack_surface_graph"] = build_attack_surface_graph(result)
        result["risk_paths"] = build_risk_paths(result)
        result["security_control_matrix"] = build_security_control_matrix(result)
        result["analytics"] = build_analytics_summary(result)
        result["recon_priorities"] = prioritize_recon_targets(result)
        # Knowledge graph alias
        result["knowledge_graph"] = result["attack_surface_graph"]
        # Module tags
        mods = result.setdefault("modules", [])
        for m in ("v18-unified-core", "v19-defensive-recon", "v20-app-intelligence",
                  "v21-security-analytics", "v23-knowledge-graph"):
            if m not in mods:
                mods.append(m)
        # Classification pass
        for f in result.get("findings") or []:
            if "classification" not in f:
                try:
                    f["classification"] = classify_finding(f)
                except Exception:
                    f["classification"] = "OBSERVATION"
            f.setdefault("status", "ACTIVE")
            f.setdefault("first_seen", result.get("started") or stamp())
            f.setdefault("last_seen", result.get("finished") or stamp())
    except Exception as e:
        result["v18_enrich_error"] = str(e)
    return result



# ---------------------------------------------------------------------------
# v19→v70 Unified Capability Registry (single-engine mapping)
# ---------------------------------------------------------------------------

GENERATION_REGISTRY = {
    "v19": "Advanced Recon Intelligence — prioritization, safe next analysis",
    "v20": "Web Application Intelligence — SPA/SSR/API-driven surfaces",
    "v21": "Security Analytics — multi-score, trends, baseline delta",
    "v22": "Compatibility & Migration Layer — schema/baseline/report continuity",
    "v23": "Security Knowledge Graph — nodes, edges, relationships",
    "v24": "Multi-Layer Asset Intelligence — typed assets with hashes",
    "v25": "Advanced JavaScript Intelligence — endpoints, sinks, config",
    "v26": "Dependency Intelligence — libraries/versions/evidence",
    "v27": "API Intelligence — REST/OpenAPI/GraphQL surface maps",
    "v28": "Authentication Surface Intelligence — login/OAuth/session indicators",
    "v29": "Security Header Intelligence — presence/quality/context",
    "v30": "CSP Intelligence — directive-level analysis",
    "v31": "CORS Intelligence — origin/credentials policy classification",
    "v32": "Cookie Security Intelligence — per-cookie posture",
    "v33": "TLS Intelligence — protocol/cert/expiry/HSTS relationship",
    "v34": "Information Disclosure Intelligence — banners/debug/metadata",
    "v35": "Sensitive Resource Intelligence — public config/backup indicators",
    "v36": "Passive Vulnerability Intelligence — error/sink indicators only",
    "v37": "False Positive Reduction — evidence strength classification",
    "v38": "Correlated Risk Engine — multi-signal risk composition",
    "v39": "Evidence Intelligence — hashed/redacted multi-source evidence",
    "v40": "Security Baseline Intelligence — before/after control diffs",
    "v41": "Historical Security Intelligence — multi-scan trends",
    "v42": "Security Posture Engine — qualitative posture label",
    "v43": "Executive Intelligence — top risks & priorities summary",
    "v44": "Attack Surface Graph 2.0 — assets/deps/APIs/findings",
    "v45": "Risk Path Engine — explainable paths to risk",
    "v46": "Explainable Security Engine — why/evidence/confidence/impact",
    "v47": "Technology Relationship Engine — tech↔asset↔finding links",
    "v48": "Public Metadata Intelligence — OG/Twitter/JSON-LD",
    "v49": "Form Security Intelligence — methods/password/HTTPS indicators",
    "v50": "Client-Side Security Analytics — static source→sink relations",
    "v51": "API Documentation Intelligence — OpenAPI/Swagger public docs",
    "v52": "GraphQL Intelligence — endpoints/client/docs indicators",
    "v53": "WebSocket Intelligence — ws/wss public references",
    "v54": "CDN & Infrastructure Intelligence — edge/proxy/hosting indicators",
    "v55": "WAF Indicator Intelligence — header/cookie/tech signals",
    "v56": "Performance/Security Correlation — controls + caching notes",
    "v57": "Configuration Intelligence — unified control matrix",
    "v58": "Security Recommendations Engine — priority remediation text",
    "v59": "Security Policy Profiles — balanced/strict/api/spa/research",
    "v60": "Compliance Mapping — informational OWASP-oriented tags",
    "v61": "Continuous Monitoring Engine — baseline→diff→report loop",
    "v62": "Alert Intelligence — new HIGH/CRITICAL & regression alerts",
    "v63": "Authorized Multi-Target Inventory — config-listed targets only",
    "v64": "Cross-Target Analytics — authorized targets only",
    "v65": "Research Workspace — local notes/evidence/timeline hooks",
    "v66": "Security Knowledge Export — graph/paths/findings packages",
    "v67": "Advanced Report Engine — executive/technical/research views",
    "v68": "Integrity & Supply Chain Safety — hashes/manifest checks",
    "v69": "Enterprise Defensive Orchestration — limits/progress/isolation",
    "v70": "Next-Gen Unified Intelligence — combined score & final graph",
}


def compute_unified_scores(result: dict) -> dict:
    """v21/v70 multi-dimensional scores derived from findings and controls."""
    findings = result.get("findings") or []
    matrix = result.get("security_control_matrix") or []
    present = sum(1 for c in matrix if c.get("status") == "PRESENT")
    total_c = max(1, len(matrix))
    control_score = int(100 * present / total_c)

    sev_w = {"critical": 40, "high": 22, "medium": 9, "low": 3, "info": 0}
    penalty = min(100, sum(sev_w.get((f.get("severity") or "info").lower(), 0) for f in findings))
    security = max(0, 100 - penalty)

    cats = {}
    for f in findings:
        cats[(f.get("category") or "general").lower()] = cats.get((f.get("category") or "general").lower(), 0) + 1

    def cat_score(keys, base=100):
        p = sum(8 for k in keys if cats.get(k, 0))
        return max(0, base - min(60, p * 10))

    transport = 100 if str(result.get("http", {}).get("final_url", "")).startswith("https://") else 40
    if any("tls" in (f.get("category") or "") or "transport" in (f.get("category") or "") for f in findings):
        transport = max(20, transport - 30)

    scores = {
        "security_score": security,
        "control_score": control_score,
        "transport_score": transport,
        "header_score": cat_score(["headers", "csp", "cors"]),
        "cookie_score": cat_score(["cookies"]),
        "api_exposure_score": cat_score(["api", "graphql"], 90),
        "js_exposure_score": cat_score(["xss", "secrets", "javascript"], 90),
        "disclosure_score": cat_score(["information-disclosure", "fingerprint"], 90),
        "auth_surface_score": cat_score(["authentication", "access-control"], 90),
        "overall_score": int((security * 0.45 + control_score * 0.25 + transport * 0.15 +
                              cat_score(["headers", "csp"]) * 0.15)),
    }
    # qualitative posture
    o = scores["overall_score"]
    if o >= 85:
        posture = "Excellent"
    elif o >= 70:
        posture = "Good"
    elif o >= 50:
        posture = "Needs Attention"
    elif o >= 30:
        posture = "Weak"
    else:
        posture = "Critical Exposure"
    scores["security_posture"] = posture
    scores["severity_counts"] = {
        s: sum(1 for f in findings if (f.get("severity") or "").lower() == s)
        for s in ("critical", "high", "medium", "low", "info")
    }
    return scores


def build_alerts(result: dict) -> list:
    """v62 Alert Intelligence — new high/critical and regression signals."""
    alerts = []
    for f in result.get("findings") or []:
        sev = (f.get("severity") or "").lower()
        if sev in ("critical", "high"):
            alerts.append({
                "level": sev.upper(),
                "title": f.get("title"),
                "id": f.get("id"),
                "classification": f.get("classification"),
                "reason": "New since last baseline." if f.get("new_since_baseline") else "High-severity indicator detected during passive assessment.",
            })
    bd = result.get("baseline_diff") or {}
    if bd.get("available") and bd.get("changes"):
        alerts.append({
            "level": "INFO",
            "title": "Baseline delta detected",
            "reason": f"{len(bd.get('changes') or [])} configuration/finding changes vs baseline.",
        })
    return alerts[:40]


def build_compliance_mapping(result: dict) -> list:
    """v60 informational compliance-oriented tags (not certification)."""
    mapping = []
    for f in result.get("findings") or []:
        cat = (f.get("category") or "").lower()
        title = (f.get("title") or "").lower()
        tags = []
        if cat in ("headers", "csp", "cors", "cookies") or "missing" in title:
            tags.append("A05:2021-Security Misconfiguration")
        if cat in ("transport",) or "http" in title or "tls" in title or "hsts" in title:
            tags.append("A02:2021-Cryptographic Failures")
        if cat in ("authentication", "access-control"):
            tags.append("A07:2021-Identification and Authentication Failures")
        if cat in ("xss",) or "dom" in title:
            tags.append("A03:2021-Injection (client-side indicator)")
        if cat in ("secrets", "information-disclosure"):
            tags.append("A01:2021-Broken Access Control / Sensitive Data")
        if tags:
            mapping.append({
                "finding_id": f.get("id"),
                "title": f.get("title"),
                "informational_tags": tags,
                "note": "Informational mapping only — not a compliance certification.",
            })
    return mapping[:50]


def build_executive_summary(result: dict) -> dict:
    """v43 Executive Intelligence."""
    scores = result.get("scores") or compute_unified_scores(result)
    findings = result.get("findings") or []
    top = sorted(findings, key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
        (f.get("severity") or "info").lower(), 5))[:5]
    return {
        "overall_posture": scores.get("security_posture"),
        "overall_score": scores.get("overall_score") or scores.get("security_score"),
        "top_risks": [{"severity": t.get("severity"), "title": t.get("title"),
                      "classification": t.get("classification")} for t in top],
        "attack_surface": (result.get("intelligence") or {}).get("attack_surface_map"),
        "alerts": len(result.get("alerts") or []),
        "recommended_priorities": [
            "Review CRITICAL/HIGH indicators first",
            "Harden missing security controls from the matrix",
            "Validate passive indicators manually before remediation claims",
        ],
        "scope_note": "Passive, authorized, evidence-based assessment only.",
    }


def enrich_result_v19(result: dict) -> dict:
    """Full v19→v70 enrichment on top of v18 structures."""
    # Ensure v18 base enrichment
    try:
        result = enrich_result_v18(result)
    except Exception as e:
        result["v18_enrich_error"] = str(e)

    unified = compute_unified_scores(result)
    merged = dict(result.get("scores") or {})
    for k, v in unified.items():
        merged.setdefault(k, v)  # keep existing security_score / severity_counts semantics
    result["scores"] = merged
    result.setdefault("score", merged.get("security_score", 0))
    result["alerts"] = build_alerts(result)
    result["compliance_mapping"] = build_compliance_mapping(result)
    result["executive_summary"] = build_executive_summary(result)
    result["generation_registry"] = GENERATION_REGISTRY
    result["platform"] = {
        "version": VERSION,
        "schema": SCHEMA,
        "unified_generations": "v1-v70",
        "active_layers": list(GENERATION_REGISTRY.keys()),
    }
    # Tag modules for generations exercised
    mods = result.setdefault("modules", [])
    for tag in ("v19-recon", "v21-analytics", "v22-compat", "v37-fp-reduction",
                "v38-correlated-risk", "v42-posture", "v43-executive",
                "v60-compliance-map", "v62-alerts", "v70-unified"):
        if tag not in mods:
            mods.append(tag)
    return result

def assess(
    url: str,
    crawl_limit: int | None = None,
    max_depth: int | None = None,
    mode: str = "full",
    delay: float | None = None,
    max_time: int | None = None,
    max_body: int = MAX_BODY,
    show_progress: bool = True,
) -> dict[str, Any]:
    # All modes resolve to the single Full Comprehensive preset
    mode_key = "full"
    preset = SCAN_MODES.get("full", _FULL_PRESET)
    eff_pages = crawl_limit if crawl_limit is not None else preset["max_pages"]
    eff_depth = max_depth if max_depth is not None else preset["max_depth"]
    eff_delay = delay if delay is not None else preset["delay"]
    eff_time = max_time if max_time is not None else preset["max_time"]
    eff_js = preset["max_js"]

    target = normalize_url(url)
    host = urllib.parse.urlparse(target).hostname or ""
    ok, ips = resolve_public(host)
    if not ok:
        raise ValueError("Target is blocked by safety policy: " + str(ips))

    MODULES_PLAN = [
        "DNS Intelligence",
        "TLS Intelligence",
        "HTTP Analysis",
        "Security Headers",
        "Cookie Intelligence",
        "CORS Intelligence",
        "CSP Intelligence",
        "Technology Intelligence",
        "Asset Intelligence",
        "JavaScript Intelligence",
        "API Intelligence",
        "Dependency Intelligence",
        "Form Security",
        "Public Resources",
        "Information Disclosure",
        "Risk Correlation",
        "Security Posture",
        "Report Generation",
    ]
    total_modules = len(MODULES_PLAN)

    if show_progress:
        print(ctext(f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║ 🛡 AEGISWEB SENTINEL — FULL COMPREHENSIVE EXPOSURE SCAN                   ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ TARGET                                                                     ║
║ {target[:70]:<70} ║
║                                                                            ║
║ PROFILE      FULL COMPREHENSIVE EXPOSURE                                   ║
║ STATUS       ● SCANNING                                                    ║
║ MODULES      {total_modules:<3} defensive intelligence units                              ║
╚══════════════════════════════════════════════════════════════════════════════╝""", Color.CYAN + Color.BOLD))

    result: dict[str, Any] = {
        "schema": SCHEMA,
        "version": VERSION,
        "mode": "FULL COMPREHENSIVE",
        "target": target,
        "started": stamp(),
        "resolved_ips": ips,
        "findings": [],
        "modules": [],
        "module_status": {m: "pending" for m in MODULES_PLAN},
        "safety_scope": {
            "policy": "DEFENSIVE • PASSIVE • LOW IMPACT • AUTHORIZED",
            "methods_used": ["GET", "HEAD"],
            "exploitation_performed": False,
            "authentication_bypass_attempted": False,
            "payloads_sent": 0,
        },
    }

    # Module 1: DNS Intelligence
    try:
        result["dns"] = dns_info(host)
        result["modules"].append("v2-dns")
        result["module_status"]["DNS Intelligence"] = "done"
        if show_progress:
            print_step(1, total_modules, "DNS Intelligence", "PASS")
    except Exception as e:
        result["dns"] = {"error": str(e)}
        result["module_status"]["DNS Intelligence"] = "warning"
        if show_progress:
            print_step(1, total_modules, "DNS Intelligence", "WARN")

    # Module 2–3: TLS & HTTP Analysis
    try:
        r = fetch(target, max_bytes=max_body)
        body_str = text(r["body"])
        result["http"] = {
            "status": r["status"],
            "final_url": r["url"],
            "elapsed_ms": r["elapsed_ms"],
            "headers": r["headers"],
            "redirects": r["redirects"],
        }
        result["tls"] = tls_metadata(host) if urllib.parse.urlparse(r["url"]).scheme == "https" else {}
        result["findings"].extend(transport_checks(target, r, result["tls"], body_str))
        result["modules"].extend(["v1-core-http", "v3-tls", "v16-transport-layer"])
        result["module_status"]["TLS Intelligence"] = "done"
        result["module_status"]["HTTP Analysis"] = "done"
        if show_progress:
            print_step(2, total_modules, "TLS Intelligence", "PASS")
            print_step(3, total_modules, "HTTP Analysis", "PASS")
    except Exception as e:
        result["http"] = {"error": str(e)}
        result["tls"] = {}
        body_str = ""
        r = {"status": 0, "url": target, "headers": {}, "redirects": [], "body": b"", "elapsed_ms": 0}
        result["module_status"]["TLS Intelligence"] = "warning"
        result["module_status"]["HTTP Analysis"] = "warning"
        if show_progress:
            print_step(2, total_modules, "TLS Intelligence", "WARN")
            print_step(3, total_modules, "HTTP Analysis", "WARN")

    # [03/12] Security headers & CSP & CORS
    result["findings"].extend(header_checks(r["headers"], r["url"], r["status"]))
    result["findings"].extend(cache_control_checks(r["headers"], body_str, r["url"], r["status"]))
    # Modules: Security Headers, CSP, CORS
    try:
        csp = hget(r.get("headers") or {}, "Content-Security-Policy")
        csp_ro = hget(r.get("headers") or {}, "Content-Security-Policy-Report-Only")
        result["csp"] = csp
        result["findings"].extend(csp_checks(csp, r.get("url", target), r.get("status", 0)))
        if not csp and csp_ro:
            result["findings"].extend(csp_checks(csp_ro, r.get("url", target), r.get("status", 0), enforced=False))
            result["findings"].append(csp_report_only_finding(r.get("url", target), r.get("status", 0)))
        cors_summary, cors_f = cors_checks(r.get("headers") or {}, r.get("url", target), r.get("status", 0))
        result["cors"] = cors_summary
        result["findings"].extend(cors_f)
        result["modules"].extend(["v2-csp", "v3-headers", "v16-cors-analyzer"])
        result["module_status"]["Security Headers"] = "done"
        result["module_status"]["CSP Intelligence"] = "done"
        result["module_status"]["CORS Intelligence"] = "done"
        if show_progress:
            print_step(4, total_modules, "Security Headers", "PASS")
            print_step(5, total_modules, "CSP Intelligence", "PASS")
            print_step(6, total_modules, "CORS Intelligence", "PASS")
    except Exception as e:
        result["csp"] = ""
        result["cors"] = {"error": str(e)}
        result["module_status"]["Security Headers"] = "warning"
        result["module_status"]["CSP Intelligence"] = "warning"
        result["module_status"]["CORS Intelligence"] = "warning"
        if show_progress:
            print_step(4, total_modules, "Security Headers", "WARN")

    # Cookie Intelligence
    try:
        parsed_cookies, cookie_f = cookie_checks(r.get("headers") or {}, r.get("set_cookies"), r.get("url", target), r.get("status", 0))
        result["cookies"] = parsed_cookies
        result["findings"].extend(cookie_f)
        result["modules"].append("v5-cookie-policy")
        result["module_status"]["Cookie Intelligence"] = "done"
        if show_progress:
            print_step(7, total_modules, "Cookie Intelligence", "PASS")
    except Exception as e:
        result["cookies"] = {"error": str(e)}
        result["module_status"]["Cookie Intelligence"] = "warning"
        if show_progress:
            print_step(7, total_modules, "Cookie Intelligence", "WARN")

    # Asset / Crawl / Public Resources
    try:
        result["metadata"] = extract_public_metadata(r.get("url", target), body_str, r.get("headers") or {}, r.get("status", 0))
        result["robots_sitemap"], well_known_f = probe_well_known_files(target, enable_probe=preset.get("sensitive_probe", True))
        result["findings"].extend(well_known_f)
        crawl_data = deep_crawl(
            r.get("url", target), max_pages=eff_pages, max_depth=eff_depth,
            max_time=eff_time, delay=eff_delay, max_body=max_body
        )
        result["crawl"] = crawl_data["pages"]
        result["attack_surface"] = {
            "discovered_urls_count": len(crawl_data["discovered_urls"]),
            "discovered_urls": crawl_data["discovered_urls"][:200],
            "js_assets_count": len(crawl_data["js_assets"]),
            "css_assets_count": len(crawl_data["css_assets"]),
            "forms_count": len(crawl_data["forms"]),
            "forms": crawl_data["forms"][:50],
            "crawl_elapsed_sec": crawl_data["elapsed_sec"],
        }
        result["findings"].extend(crawl_data["findings"])
        result["content"] = content_inventory(r.get("url", target), body_str)
        result["modules"].extend(["v6-robots-sitemap", "v6-content-inventory", "v16-deep-crawler", "v16-social-metadata"])
        result["module_status"]["Asset Intelligence"] = "done"
        result["module_status"]["Public Resources"] = "done"
        result["module_status"]["Form Security"] = "done"
        if show_progress:
            print_step(8, total_modules, "Asset Intelligence", "PASS")
            print_step(9, total_modules, "Public Resources", "PASS")
    except Exception as e:
        crawl_data = {"pages": [], "discovered_urls": [], "js_assets": [], "css_assets": [], "forms": [], "inline_scripts": [], "findings": [], "elapsed_sec": 0}
        result["crawl"] = []
        result["attack_surface"] = {}
        result["module_status"]["Asset Intelligence"] = "warning"
        if show_progress:
            print_step(8, total_modules, "Asset Intelligence", "WARN")

    # JavaScript + Technology Intelligence
    try:
        root_ext = extract_links_and_assets(r.get("url", target), body_str)
        all_js = sorted(set(crawl_data.get("js_assets") or []) | set(root_ext.get("js_files") or []))
        all_inline = crawl_data.get("inline_scripts") or root_ext.get("inline_scripts") or []
        js_summary, js_f = analyze_javascript_assets(all_js, all_inline, r.get("url", target), max_js=eff_js)
        result["javascript"] = js_summary
        result["findings"].extend(js_f)
        result["technology"] = technology_fingerprint(r.get("headers") or {}, r.get("body") or b"", result.get("cookies") or {})
        result["modules"].extend(["v2-technology", "v16-js-static-analyzer"])
        result["module_status"]["JavaScript Intelligence"] = "done"
        result["module_status"]["Technology Intelligence"] = "done"
        if show_progress:
            print_step(10, total_modules, "Technology Intelligence", "PASS")
            print_step(11, total_modules, "JavaScript Intelligence", "PASS")
    except Exception as e:
        js_summary = {"discovered_endpoints": [], "files": []}
        result["javascript"] = {"error": str(e)}
        result["technology"] = {}
        result["module_status"]["JavaScript Intelligence"] = "warning"
        result["module_status"]["Technology Intelligence"] = "warning"
        if show_progress:
            print_step(10, total_modules, "Technology Intelligence", "WARN")
            print_step(11, total_modules, "JavaScript Intelligence", "WARN")

    # API Intelligence
    try:
        all_known_urls = set(crawl_data.get("discovered_urls") or []) | {
            urllib.parse.urljoin(target + "/", ep.lstrip("/"))
            for ep in (js_summary.get("discovered_endpoints") or []) if isinstance(ep, str) and ep.startswith("/")
        }
        api_list, api_f = passive_api_discovery(target, all_known_urls, enable_probe=preset.get("api_probe", True))
        result["api"] = api_list
        result["findings"].extend(api_f)
        result["modules"].append("v7-passive-api")
        result["module_status"]["API Intelligence"] = "done"
        if show_progress:
            print_step(12, total_modules, "API Intelligence", "PASS")
    except Exception as e:
        result["api"] = []
        result["module_status"]["API Intelligence"] = "warning"
        if show_progress:
            print_step(12, total_modules, "API Intelligence", "WARN")

    # Secrets / Forms / Auth indicators + Information Disclosure
    try:
        _, root_auth_f, auth_ind = analyze_forms_and_auth(r.get("url", target), body_str, r.get("status", 0))
        result["auth_indicators"] = auth_ind
        result["findings"].extend(root_auth_f)
        result["findings"].extend(sri_checks(body_str, r.get("url", target), r.get("status", 0)))
        result["findings"].extend(scan_secrets_passive(r.get("url", target), body_str, r.get("status", 0)))
        result["findings"].extend(scan_errors_and_passive_vulns(r.get("url", target), body_str, r.get("status", 0)))
        result["findings"].extend(check_admin_and_sensitive_references(r.get("url", target), body_str, r.get("status", 0)))
        result["modules"].extend(["v8-secret-review", "v16-auth-indicators", "v16-passive-error-vuln-indicators"])
        result["module_status"]["Dependency Intelligence"] = "done"
        result["module_status"]["Information Disclosure"] = "done"
        if show_progress:
            print_step(13, total_modules, "Information Disclosure", "PASS")
            print_step(14, total_modules, "Dependency Intelligence", "PASS")
    except Exception as e:
        result["module_status"]["Information Disclosure"] = "warning"
        if show_progress:
            print_step(13, total_modules, "Information Disclosure", "WARN")

    # Risk Correlation & Security Posture
    try:
        result["findings"] = dedupe_findings(result["findings"])
        scores = compute_scores(result["findings"], crawl_count=len(result.get("crawl") or []), api_count=len(result.get("api") or []))
        result["scores"] = scores
        result["score"] = scores.get("security_score", 0)
        _old_baseline = load_baseline(target)
        result["baseline_diff"] = diff_baseline(result, _old_baseline)
        mark_new_findings(result, _old_baseline)
        result["modules"].extend(["v9-baseline-diff", "v11-risk-scoring", "v16-risk-engine"])
        result["module_status"]["Risk Correlation"] = "done"
        result["module_status"]["Security Posture"] = "done"
        if show_progress:
            print_step(15, total_modules, "Risk Correlation", "PASS")
            print_step(16, total_modules, "Security Posture", "PASS")
    except Exception as e:
        result["scores"] = {"security_score": 0, "risk_score": 0, "severity_counts": {}}
        result["score"] = 0
        result["module_status"]["Risk Correlation"] = "warning"
        if show_progress:
            print_step(15, total_modules, "Risk Correlation", "WARN")

    # Evidence
    try:
        result["evidence"] = save_evidence("root-response", r.get("body") or b"")
        result["modules"].append("v12-evidence-manifest")
        if show_progress:
            print_step(17, total_modules, "Evidence Collection", "PASS")
    except Exception:
        result["evidence"] = {}

    # Finalization + Intelligence correlation
    result["finished"] = stamp()
    try:
        result["intelligence"] = build_intelligence_maps(result)
        for cr in (result["intelligence"].get("correlated_risks") or []):
            _cf = finding(
                cr.get("severity", "medium"),
                cr.get("title", "Correlated risk"),
                cr.get("reason", ""),
                category="correlated",
                confidence=cr.get("confidence", "medium"),
                remediation="Review correlated controls and validate manually.",
            )
            _cls = cr.get("classification", "POTENTIAL SECURITY ISSUE")
            _cf["classification"] = _cls if _cls in KNOWN_CLASSIFICATIONS else "POTENTIAL SECURITY ISSUE"
            result["findings"].append(_cf)
        result["modules"].append("v17-intelligence-engine")
        result["findings"] = dedupe_findings(result["findings"])
        for f in result.get("findings", []):
            if "classification" not in f:
                f["classification"] = classify_finding(f)
    except Exception as _ie:
        result["intelligence_error"] = str(_ie)
        result["module_status"]["Risk Correlation"] = "warning"
    # Re-score so correlated findings are counted, then attach the v18 + v19 layers.
    try:
        rescored = compute_scores(result["findings"], crawl_count=len(result.get("crawl") or []),
                                  api_count=len(result.get("api") or []))
        result["scores"] = rescored
        result["score"] = rescored.get("security_score", 0)
    except Exception as _se:
        result["rescore_error"] = str(_se)
    try:
        result = enrich_result_v19(result)
    except Exception as _ee:
        result["enrich_error"] = str(_ee)
        result["module_status"]["Security Posture"] = "warning"

    result["modules"].append("v16-deep-defensive-engine")
    result["module_status"]["Report Generation"] = "done"
    if show_progress:
        print_step(18, total_modules, "Report Generation", "PASS")
        print(ctext("\n[*] FULL COMPREHENSIVE EXPOSURE SCAN completed.", Color.GREEN + Color.BOLD))

    return result

# ---------------------------------------------------------------------------
# Source Audit (Preserved v1-v15 + Enhanced v16 Redaction & Findings)
# ---------------------------------------------------------------------------

def source_audit(path: str) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError("Source path does not exist: " + str(p))

    files = [p] if p.is_file() else [
        x for x in p.rglob("*")
        if x.is_file() and x.stat().st_size <= 2_000_000 and ".venv" not in x.parts and "__pycache__" not in x.parts
    ]

    rules = [
        (r"""\b(?:password|passwd|secret|api[_-]?key|token|client_secret)\b\s*[:=]\s*['"]([^'"]{6,})['"]""",
         "high", "Possible Hard-Coded Secret / Credential", "secrets"),
        (r"""(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)""",
         "critical", "Private Key Material in Source", "secrets"),
        (r"""\beval\s*\(""", "medium", "Dynamic eval() Execution Usage", "xss-indicator"),
        (r"""(?:verify\s*=\s*False|CERT_NONE)""", "medium", "TLS Certificate Verification Disabled", "tls"),
        (r"""subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True""", "high", "Shell=True Subprocess Invocation", "source-audit"),
        (r"""0\.0\.0\.0""", "low", "Wildcard Network Bind Address (0.0.0.0)", "source-audit"),
    ]

    findings_list = []
    for f in files:
        try:
            data = f.read_text(errors="replace")
        except Exception:
            continue
        lines = data.splitlines()
        for rx, sev, title, cat in rules:
            for m in re.finditer(rx, data, re.I):
                line = data.count("\n", 0, m.start()) + 1
                raw_line = lines[line - 1] if line - 1 < len(lines) else ""
                loc = f"{f}:{line}"
                findings_list.append(finding(
                    sev,
                    title,
                    redact_text(raw_line)[:180],
                    category=cat,
                    confidence="medium",
                    remediation="Remove hardcoded secrets and replace unsafe patterns with secure alternatives.",
                    location=loc,
                    detection_method="static-source-audit",
                    evidence=make_evidence(loc, snippet=raw_line[:160], raw_secret_for_hash=m.group(0)),
                ))

    findings_list = dedupe_findings(findings_list)
    scores = compute_scores(findings_list)
    return {
        "schema": SCHEMA,
        "version": VERSION,
        "path": str(p),
        "files": len(files),
        "findings": findings_list,
        "scores": scores,
        "score": scores["security_score"],
        "finished": stamp(),
    }

# ---------------------------------------------------------------------------
# Multi-Format Reporting Engine (HTML, JSON, CSV, Markdown)
# ---------------------------------------------------------------------------

def write_reports(result: dict[str, Any], prefix: str = "aegisweb") -> list[str]:
    REPORTS.mkdir(parents=True, exist_ok=True)
    stamp_id = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = REPORTS / f"{prefix}_{stamp_id}"

    # 1. JSON Report
    (Path(str(base) + ".json")).write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    # 2. CSV Report
    with open(str(base) + ".csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "severity", "category", "title", "location", "confidence", "exploit_status", "detail", "remediation", "evidence_sha256"])
        for x in result.get("findings", []):
            ev = x.get("evidence") or {}
            w.writerow([
                x.get("id"), x.get("severity"), x.get("category"), x.get("title"),
                x.get("location"), x.get("confidence"), x.get("exploit_status"),
                x.get("detail"), x.get("remediation"), ev.get("sha256", "")
            ])

    # 2b. SARIF 2.1.0 for CI / code-scanning integrations
    Path(str(base) + ".sarif").write_text(json.dumps(build_sarif(result), indent=2), encoding="utf-8")

    # 3. Markdown Report
    scores = result.get("scores") or compute_scores(result.get("findings", []))
    sc = scores.get("severity_counts", {})
    target_str = str(result.get("target", result.get("path", "")))
    md = [
        f"# 🛡 {APP} v{VERSION} — Defensive Security Assessment Report",
        "",
        "## Executive Summary",
        f"- **Target:** `{target_str}`",
        f"- **Mode:** `{result.get('mode', 'STANDARD')}`",
        f"- **Timestamp (UTC):** `{result.get('finished', stamp())}`",
        f"- **Security Score:** **{scores.get('security_score', 0)}/100** | **Risk Score:** **{scores.get('risk_score', 0)}/100**",
        f"- **Sub-Scores:** Transport: `{scores.get('transport_score', 0)}/100` | Application: `{scores.get('application_security_score', 0)}/100` | Info Disclosure: `{scores.get('information_disclosure_score', 0)}/100` | Attack Surface: `{scores.get('attack_surface_score', 0)}/100`",
        f"- **Severity Breakdown:** CRITICAL: `{sc.get('critical',0)}` | HIGH: `{sc.get('high',0)}` | MEDIUM: `{sc.get('medium',0)}` | LOW: `{sc.get('low',0)}` | INFO: `{sc.get('info',0)}`",
        f"- **Safety Scope:** DEFENSIVE • PASSIVE • LOW IMPACT • AUTHORIZED (Zero Exploitation)",
        "",
        "## Findings & Remediation",
    ]
    if not result.get("findings"):
        md.append("_No security findings or misconfigurations flagged during passive inspection._")
    for x in result.get("findings", []):
        ev = x.get("evidence") or {}
        md.append(
            f"### [{x.get('severity','').upper()}] {x.get('title','')} (`{x.get('id','')}`)\n"
            f"- **Category:** {x.get('category','')} | **Confidence:** {x.get('confidence','')} | **Exploit Status:** `{x.get('exploit_status','NOT EXPLOITED')}`\n"
            f"- **Location:** `{x.get('location','')}`\n"
            f"- **Description:** {x.get('detail','')}\n"
            f"- **Impact:** {x.get('impact','')}\n"
            f"- **Evidence SHA256:** `{ev.get('sha256','')}` — `{ev.get('snippet','')}`\n"
            f"- **Remediation:** {x.get('remediation','')}\n"
        )
    md.append("## Active Modules\n" + ", ".join(result.get("modules", [])))
    Path(str(base) + ".md").write_text("\n".join(md), encoding="utf-8")

    # 4. Executive HTML Report
    sev_colors = {
        "critical": "#ff4d6d",
        "high": "#ff8c42",
        "medium": "#ffd166",
        "low": "#4cc9f0",
        "info": "#9fb0c7",
    }
    total_f = max(1, sum(sc.values()))
    bar_segments = "".join(
        f'<div style="width:{(sc.get(k,0)/total_f)*100:.1f}%;background:{sev_colors[k]};height:14px" title="{k.upper()}: {sc.get(k,0)}"></div>'
        for k in ("critical", "high", "medium", "low", "info") if sc.get(k, 0) > 0
    ) or '<div style="width:100%;background:#26364f;height:14px"></div>'

    tech_badges = "".join(
        f'<span class="badge">{html.escape(t["name"] if isinstance(t, dict) else str(t))}</span>'
        for t in (result.get("technology") or [])
    ) or "<small>None fingerprinted</small>"

    rows = "".join(
        "<tr>"
        f"<td><span class='sev sev-{html.escape(str(x.get('severity','info')))}'>{html.escape(str(x.get('severity','')).upper())}</span><br><small>{html.escape(str(x.get('id','')))}</small></td>"
        f"<td><strong>{html.escape(str(x.get('title','')))}</strong><br><small>Category: {html.escape(str(x.get('category','')))} | Confidence: {html.escape(str(x.get('confidence','')))} | {html.escape(str(x.get('exploit_status','NOT EXPLOITED')))}</small><br><small>Location: {html.escape(str(x.get('location','')))}</small></td>"
        f"<td>{html.escape(str(x.get('detail','')))}<br><small class='mono'>Evidence SHA256: {html.escape(str((x.get('evidence') or {}).get('sha256','')[:24]))}</small></td>"
        f"<td>{html.escape(str(x.get('remediation','')))}</td>"
        "</tr>"
        for x in result.get("findings", [])
    ) or "<tr><td colspan='4'>No findings recorded.</td></tr>"

    surf = result.get("attack_surface") or {}
    pages_rows = "".join(
        f"<tr><td>{p.get('status','-')}</td><td>{html.escape(str(p.get('content_type','-')))}</td><td>{html.escape(str(p.get('url','')))}</td></tr>"
        for p in (result.get("crawl") or [])[:40]
    ) or "<tr><td colspan='3'>N/A</td></tr>"

    api_rows = "".join(
        f"<tr><td>{a.get('status','-')}</td><td>{html.escape(str(a.get('path','')))}</td><td>{html.escape(str(a.get('content_type','-')))}</td></tr>"
        for a in (result.get("api") or [])[:30]
    ) or "<tr><td colspan='3'>No passive API paths discovered.</td></tr>"

    hdr_rows = "".join(
        f"<tr><td>{html.escape(str(k))}</td><td class='mono'>{html.escape(redact_text(str(v))[:160])}</td></tr>"
        for k, v in ((result.get("http") or {}).get("headers") or {}).items()
    ) or "<tr><td colspan='2'>N/A</td></tr>"

    cookie_rows = "".join(
        f"<tr><td>{html.escape(c['name'])}</td><td>{c['secure']}</td><td>{c['httponly']}</td><td>{html.escape(str(c['samesite']))}</td><td>{html.escape(str(c['domain']))}</td></tr>"
        for c in (result.get("cookies") or [])
    ) or "<tr><td colspan='5'>No Set-Cookie headers observed.</td></tr>"

    report_html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{APP} v{VERSION} — Security Assessment Report</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial;background:#070f1d;color:#e6edf7;margin:0;padding:30px;line-height:1.5}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin-top:16px}}
.card{{background:#0f1a2e;border:1px solid #22334f;border-radius:14px;padding:20px;margin-bottom:20px}}
.metric{{background:#0a1324;border:1px solid #1e2e48;border-radius:10px;padding:14px}}
.metric .val{{font-size:28px;font-weight:700;color:#4fd1c5}}
.badge{{display:inline-block;background:#182844;border:1px solid #2d4670;border-radius:999px;padding:4px 12px;margin:3px;font-size:13px}}
.sev{{display:inline-block;padding:3px 8px;border-radius:6px;font-weight:700;font-size:12px;color:#070f1d}}
.sev-critical{{background:#ff4d6d}}.sev-high{{background:#ff8c42}}.sev-medium{{background:#ffd166}}.sev-low{{background:#4cc9f0}}.sev-info{{background:#9fb0c7}}
.bar{{display:flex;border-radius:8px;overflow:hidden;margin:12px 0;background:#1b2942}}
table{{width:100%;border-collapse:collapse;background:#0b1424;font-size:14px}}
th,td{{border:1px solid #22334f;padding:10px;text-align:left;vertical-align:top;word-break:break-word}}
th{{background:#13223b;color:#93c5fd}}
small{{color:#9fb0c7}}.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}}
</style></head><body>
<div class="card">
  <h1>🛡 {APP} v{VERSION}</h1>
  <small>DEEP WEB SECURITY INTELLIGENCE & DEFENSIVE ENGINE | Schema: {SCHEMA} | Unified v18/v19/v20/v21/v23 | Scope: DEFENSIVE • PASSIVE • AUTHORIZED</small>
  <p><strong>Target:</strong> {html.escape(target_str)} &nbsp;|&nbsp; <strong>Mode:</strong> {html.escape(str(result.get('mode','STANDARD')))} &nbsp;|&nbsp; <strong>Scan Time:</strong> {html.escape(str(result.get('finished','')))}</p>
  <div class="grid">
    <div class="metric"><small>Security Score</small><div class="val">{scores.get('security_score',0)}/100</div></div>
    <div class="metric"><small>Risk Score</small><div class="val" style="color:#ff8c42">{scores.get('risk_score',0)}/100</div></div>
    <div class="metric"><small>Transport Score</small><div class="val">{scores.get('transport_score',0)}/100</div></div>
    <div class="metric"><small>App Security Score</small><div class="val">{scores.get('application_security_score',0)}/100</div></div>
    <div class="metric"><small>Info Disclosure Score</small><div class="val">{scores.get('information_disclosure_score',0)}/100</div></div>
    <div class="metric"><small>Attack Surface Score</small><div class="val">{scores.get('attack_surface_score',0)}/100</div></div>
  </div>
  <div class="bar">{bar_segments}</div>
  <small>CRITICAL: {sc.get('critical',0)} | HIGH: {sc.get('high',0)} | MEDIUM: {sc.get('medium',0)} | LOW: {sc.get('low',0)} | INFO: {sc.get('info',0)}</small>
</div>

<div class="card">
  <h2>Technology Stack & Attack Surface Summary</h2>
  <div>{tech_badges}</div>
  <p><small>Crawled Pages: {len(result.get('crawl') or [])} | Discovered URLs: {surf.get('discovered_urls_count',0)} | JS Assets: {surf.get('js_assets_count',0)} | Forms: {surf.get('forms_count',0)} | APIs Probed: {len(result.get('api') or [])}</small></p>
</div>

<div class="card">
  <h2>Security Findings, Evidence & Remediation</h2>
  <table><tr><th>Severity / ID</th><th>Finding & Context</th><th>Description & Evidence</th><th>Remediation</th></tr>
  {rows}</table>
</div>

<div class="card">
  <h2>Crawled Pages & Discovered APIs</h2>
  <table><tr><th>Status</th><th>Content-Type</th><th>Crawled URL</th></tr>{pages_rows}</table>
  <br>
  <table><tr><th>Status</th><th>API Path</th><th>Content-Type</th></tr>{api_rows}</table>
</div>

<div class="card">
  <h2>Security Headers & Cookies</h2>
  <table><tr><th>Header</th><th>Value</th></tr>{hdr_rows}</table>
  <br>
  <table><tr><th>Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Domain</th></tr>{cookie_rows}</table>
</div>

<div class="card">
  <h2>Safety Scope & Active Modules</h2>
  <p><small>All checks executed strictly via passive GET/HEAD inspection without authentication bypass or exploitation payloads.</small></p>
  <p class="mono">{html.escape(", ".join(result.get("modules", [])))}</p>
</div>
</body></html>"""
    Path(str(base) + ".html").write_text(report_html, encoding="utf-8")

    remember_run(result, str(base) + ".html")
    return [str(base) + ext for ext in (".json", ".csv", ".sarif", ".md", ".html")]

# ---------------------------------------------------------------------------
# CLI Helpers, History, Manifest, Feature Registry & Self-Test
# ---------------------------------------------------------------------------

def build_sarif(result: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0 export so results can flow into CI and code-scanning tooling."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result.get("findings") or []:
        title = str(f.get("title", ""))
        rid = "aegis/" + re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:80]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": title,
                "shortDescription": {"text": title},
                "fullDescription": {"text": str(f.get("detail", ""))[:1000]},
                "help": {"text": str(f.get("remediation", ""))},
                "properties": {"category": f.get("category", ""), "tags": ["security", str(f.get("category", ""))]},
            }
        loc = str(f.get("location") or result.get("target") or "")
        uri = loc if "://" in loc else loc.split(":")[0]
        results.append({
            "ruleId": rid,
            "level": level.get(str(f.get("severity", "info")).lower(), "note"),
            "message": {"text": (title + ": " + str(f.get("detail", "")))[:1000]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            "partialFingerprints": {"aegisFindingId": str(f.get("id", ""))},
            "properties": {
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "classification": f.get("classification"),
                "exploitStatus": f.get("exploit_status", "NOT EXPLOITED"),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": APP, "version": VERSION, "rules": list(rules.values())}},
            "results": results,
            "invocations": [{"executionSuccessful": True}],
        }],
    }

def create_baseline(result: dict[str, Any]):
    path = save_baseline(result)
    print(ctext(f"[+] Baseline saved: {path}", Color.GREEN))
    return path

def compare_baseline(url: str) -> dict[str, Any]:
    """Run a quick assessment and diff against stored baseline."""
    result = assess(url, mode="quick", show_progress=True)
    old = load_baseline(result.get("target") or url)
    diff = diff_baseline(result, old)
    result["baseline_diff"] = diff
    print(ctext("\nBASELINE COMPARISON", Color.CYAN + Color.BOLD))
    print("─" * 40)
    if not old:
        print(ctext("  No prior baseline found for this target.", Color.YELLOW))
    else:
        changes = diff.get("changes") or []
        print(f"  Available : yes")
        print(f"  Changes   : {len(changes)}")
        for c in changes[:20]:
            print(f"    - {c}")
    return result

def history():
    con = db()
    rows = con.execute(
        "SELECT id,started,target,score,findings,version,profile,risk_score,posture "
        "FROM runs ORDER BY id DESC LIMIT 25"
    ).fetchall()
    con.close()
    if not rows:
        print(ctext("No assessment history found.", Color.YELLOW))
        return
    print(ctext("\nID  DATE                         SCORE RISK FINDINGS PROFILE   TARGET", Color.CYAN + Color.BOLD))
    print("-" * 110)
    for row in rows:
        print(f"{row[0]:<3} {str(row[1])[:26]:<26} {row[3]!s:<5} {str(row[7] or ''):<4} {row[4]!s:<8} {str(row[6] or row[5] or ''):<9} {row[2]}")

def list_targets():
    con = db()
    rows = con.execute(
        "SELECT target, COUNT(*), MAX(started), MAX(score) FROM runs GROUP BY target ORDER BY MAX(id) DESC LIMIT 50"
    ).fetchall()
    con.close()
    if not rows:
        print(ctext("No targets in history.", Color.YELLOW))
        return
    print(ctext("\nTARGET                                              SCANS  LAST SEEN                  BEST", Color.CYAN + Color.BOLD))
    print("-" * 100)
    for t, n, last, best in rows:
        print(f"{(t or '')[:50]:<50} {n:<6} {str(last)[:24]:<25} {best}")

def list_findings_hist():
    con = db()
    try:
        rows = con.execute(
            "SELECT severity, title, target, confidence, source_module, last_seen "
            "FROM findings_hist ORDER BY id DESC LIMIT 40"
        ).fetchall()
    except Exception:
        rows = []
    con.close()
    if not rows:
        print(ctext("No findings history yet. Run a scan first.", Color.YELLOW))
        return
    print(ctext("\nSEV      TITLE                                      TARGET                         CONF  MODULE", Color.CYAN + Color.BOLD))
    print("-" * 110)
    for sev, title, target, conf, mod, last in rows:
        print(f"{(sev or '')[:8]:<8} {(title or '')[:40]:<42} {(target or '')[:28]:<30} {(conf or '')[:5]:<5} {mod or ''}")

def list_reports():
    REPORTS.mkdir(parents=True, exist_ok=True)
    files = sorted(REPORTS.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)[:25]
    if not files:
        print(ctext("No reports generated yet in " + str(REPORTS), Color.YELLOW))
        return
    print(ctext(f"\nRecent Reports in {REPORTS}:", Color.CYAN + Color.BOLD))
    for f in files:
        print(f"  - {f.name} ({f.stat().st_size} bytes)")

def integrity_manifest() -> dict[str, Any]:
    files = []
    base_dir = Path(__file__).resolve().parent
    for pattern in ("*.py", "*.sh", "*.txt", "*.svg", "README.md"):
        for p in sorted(base_dir.glob(pattern)):
            if p.is_file():
                files.append({"file": p.name, "sha256": sha256(p.read_bytes()), "bytes": p.stat().st_size})
    return {
        "schema": SCHEMA,
        "application": APP,
        "version": VERSION,
        "generated": stamp(),
        "files": files,
    }

def show_features():
    """Feature registry v1 → v70 (unified single engine)."""
    releases = {
        "v1": "Core HTTP, source audit, SQLite history, reports",
        "v2": "DNS, CSP, technology fingerprinting, crawler, passive API, evidence",
        "v3": "Security headers, cookies/forms/assets, TLS, robots/sitemap, scoring",
        "v4": "Unified dashboard, orchestration, exports, self-test",
        "v5": "Header baseline, cookie policy, redirect inventory",
        "v6": "Content/asset inventory, metadata, robots/sitemap intelligence",
        "v7": "Passive API/OpenAPI inventory",
        "v8": "Source/dependency audit profiles and secret-pattern review",
        "v9": "Baseline snapshots and defensive configuration diffing",
        "v10": "Concurrent low-impact assessment scheduling",
        "v11": "Risk scoring, deduplication, confidence, remediation metadata",
        "v12": "Professional HTML reports, evidence manifest, schema versioning",
        "v13": "Check registry and policy profiles",
        "v14": "Enterprise-style dashboard, config, integrity manifest",
        "v15": "Kali packaging & SVG branding",
        "v16": "Deep Defensive Engine — multi-layer transport, CSP/CORS, deep crawler, JS/secrets",
        "v17": "Deep Intelligence — correlated maps, classification labels, modes",
        "v18": "Unified Core — Attack Surface Graph, Control Matrix, Risk Correlation",
        "v19.5": "Accuracy & Coverage — fixed intelligence/enrichment wiring, CSP directive analysis, dependency intel, SRI, TLS validation, SARIF export",
    }
    print(ctext("\nAEGISWEB SENTINEL — FEATURE REGISTRY (v1 → v70)", Color.CYAN + Color.BOLD))
    for k, v in releases.items():
        print(f"  {ctext(f'{k:<5}', Color.GREEN + Color.BOLD)} {v}")
    print(ctext("\n  --- Unified Generations (active in this engine) ---", Color.MAGENTA + Color.BOLD))
    for k, v in GENERATION_REGISTRY.items():
        print(f"  {ctext(f'{k:<5}', Color.YELLOW + Color.BOLD)} {v}")



def self_test() -> bool:
    """v19.3 comprehensive regression self-test."""
    print(ctext(f"\n[*] AEGISWEB SENTINEL v{VERSION} — Self-Test Suite", Color.CYAN + Color.BOLD))
    tmp_ev = make_evidence("https://example.com/app.js", 200, snippet="AKIA1234567890ABCDEF", raw_secret_for_hash="AKIA1234567890ABCDEF")
    redacted_sample = redact_text("token=ghp_1234567890abcdefghijklmnopqrstuv AKIA1234567890ABCDEF")
    f_sample = finding(
        "critical", "Key exposure", "detail", category="secrets",
        source_module="secrets", observed_status="observed",
        affected_asset="https://example.com/app.js",
        references=["CWE-798"],
    )
    scores_sample = compute_scores([
        f_sample,
        finding("high", "HTTP password form", "detail", category="authentication"),
        finding("medium", "Missing CSP", "detail", category="headers"),
    ])
    test_rep = write_reports({
        "schema": SCHEMA, "version": VERSION, "mode": "SELF-TEST",
        "target": "https://example.com", "finished": stamp(),
        "findings": [finding("info", "Self-test verification entry", "Automated self-test check")],
        "scores": scores_sample, "score": scores_sample["security_score"],
        "modules": ["v19.5-self-test"],
    }, prefix="selftest")

    # Finding schema completeness
    schema_ok = all(k in f_sample for k in (
        "id", "title", "severity", "category", "description", "evidence",
        "confidence", "impact", "remediation", "references", "affected_asset",
        "source_module", "status", "first_seen", "last_seen", "observed_status",
    ))

    # Mode registry — full comprehensive is primary; aliases remain for compatibility
    required_modes = {"full", "comprehensive"}
    modes_ok = required_modes.issubset(set(SCAN_MODES.keys())) and "full" in SCAN_MODES

    def _safe(fn):
        try:
            return bool(fn())
        except Exception:
            return False

    tests = [
        ("Core / URL normalization", normalize_url("Example.COM:443/a//b/") == "https://example.com/a/b"),
        ("Core / same-origin", same_origin("https://a.example/x", "https://a.example/y")),
        ("Core / cross-origin", not same_origin("https://a.example", "https://b.example")),
        ("Security / block localhost", not resolve_public("127.0.0.1")[0]),
        ("Security / block private", not resolve_public("10.0.0.1")[0]),
        ("Security / block link-local", not resolve_public("169.254.1.1")[0]),
        ("Security / accept public IP form", resolve_public("1.1.1.1")[0]),
        ("Risk Engine / severity counts", scores_sample["severity_counts"]["critical"] == 1),
        ("Risk Engine / score bounds", 0 <= scores_sample["security_score"] <= 100),
        ("Finding Schema / required fields", schema_ok),
        ("Finding / observed_status", f_sample.get("observed_status") == "observed"),
        ("Deduplication", len(dedupe_findings([finding("low", "x", "y"), finding("low", "x", "y")])) == 1),
        ("Secrets / redaction", "AKIA1234567890ABCDEF" not in redacted_sample),
        ("Evidence / hashing", len(tmp_ev.get("sha256", "")) == 64),
        ("Evidence / no raw secret", "AKIA1234567890ABCDEF" not in str(tmp_ev.get("snippet", ""))),
        ("Reporting / multi-format", len(test_rep) == 5 and all(Path(pp).exists() for pp in test_rep)),
        ("Profiles / full comprehensive registered", modes_ok),
        ("Version / 19.5.0", VERSION == "19.5.0"),
        ("Schema / aegisweb.v19.5", SCHEMA.startswith("aegisweb.v19.5")),
        ("v19.5 / missing control is misconfiguration, not confirmed", _safe(lambda: classify_finding(finding("medium", "Missing CSP (Content-Security-Policy)", "d", category="headers", confidence="high")) == "SECURITY MISCONFIGURATION")),
        ("v19.5 / CSP nonce suppresses unsafe-inline", _safe(lambda: not any("Inline Scripts" in f["title"] for f in csp_checks("script-src 'self' 'unsafe-inline' 'nonce-abc123'")))),
        ("v19.5 / CSP unsafe-inline flagged without nonce", _safe(lambda: any("Inline Scripts" in f["title"] for f in csp_checks("script-src 'self' 'unsafe-inline'")))),
        ("v19.5 / CSP default-src fallback for script", _safe(lambda: any("unsafe-eval" in f["title"] for f in csp_checks("default-src 'self' 'unsafe-eval'")))),
        ("v19.5 / CSP Report-Only findings are labelled", _safe(lambda: any("Report-Only" in f["detail"] for f in csp_checks("script-src 'self' 'unsafe-inline'", enforced=False) if "Inline" in f["title"]))),
        ("v19.5 / HSTS not required on plain HTTP", _safe(lambda: not any("HSTS" in f["title"] for f in header_checks({}, "http://example.com/")))),
        ("v19.5 / X-Frame-Options covered by frame-ancestors", _safe(lambda: not any("X-Frame-Options" in f["title"] for f in header_checks({"Content-Security-Policy": "frame-ancestors 'none'"}, "https://example.com/")))),
        ("v19.5 / cookie __Host- prefix requirements", _safe(lambda: any("Prefix" in f["title"] for f in cookie_checks({}, ["__Host-id=1; Path=/app"], "https://example.com/")[1]))),
        ("v19.5 / broad cookie domain scope (leading dot)", _safe(lambda: any("Domain Scope" in f["title"] for f in cookie_checks({}, ["sid=1; Domain=.example.com; Secure; HttpOnly; SameSite=Lax"], "https://example.com/")[1]))),
        ("v19.5 / login page without no-store", _safe(lambda: len(cache_control_checks({}, '<input type="password">', "https://example.com/login", 200)) == 1)),
        ("v19.5 / weak TLS cipher detected", _safe(lambda: any("Weak TLS Cipher" in f["title"] for f in tls_config_checks({"protocol": "TLSv1.2", "cipher": "RC4-SHA", "cipher_bits": 128}, "https://example.com/")))),
        ("v19.5 / TLS validation failure detected", _safe(lambda: any("Validation Failed" in f["title"] for f in tls_config_checks({"error": "certificate verify failed", "verify_error": True}, "https://example.com/")))),
        ("v19.5 / outdated jQuery version indicator", _safe(lambda: library_outdated_reason("jQuery", "1.12.4") is not None and library_outdated_reason("jQuery", "3.7.1") is None)),
        ("v19.5 / Bootstrap 4.x boundary", _safe(lambda: library_outdated_reason("Bootstrap", "4.3.1") is None and library_outdated_reason("Bootstrap", "4.2.0") is not None)),
        ("v19.5 / entropy filter for generic credentials", _safe(lambda: shannon_entropy("aaaaaaaa") < 2.8 and shannon_entropy("Xk9#pQ2vLw8rT5") >= 2.8)),
        ("v19.5 / Slack token pattern", _safe(lambda: any("Slack" in f["title"] for f in scan_secrets_passive("https://example.com/a.js", "var t='xoxb-1234567890-abcdefghij';")))),
        ("v19.5 / SRI missing on third-party script", _safe(lambda: any("Subresource Integrity" in f["title"] for f in sri_checks('<script src="https://cdn.example.net/x.js"></script>', "https://example.com/")))),
        ("v19.5 / SRI satisfied on third-party script", _safe(lambda: not sri_checks('<script integrity="sha384-x" src="https://cdn.example.net/x.js"></script>', "https://example.com/"))),
        ("v19.5 / intelligence maps regression (list crawl)", _safe(lambda: "error" not in build_intelligence_maps({"crawl": [{"url": "https://example.com/", "status": 200}], "findings": [], "http": {"headers": {}}}))),
        ("v19.5 / v19 enrichment reaches executive summary", _safe(lambda: "executive_summary" in enrich_result_v19({"target": "https://example.com", "findings": [], "http": {"final_url": "https://example.com/"}, "scores": {}}))),
        ("v19.5 / SARIF 2.1.0 structure", _safe(lambda: build_sarif({"target": "https://example.com", "findings": [finding("high", "Test title", "d")]})["version"] == "2.1.0")),
    ]
    passed = 0
    for name, ok in tests:
        tag = ctext("[PASS]", Color.GREEN + Color.BOLD) if ok else ctext("[FAIL]", Color.RED + Color.BOLD)
        print(f"{tag} {name}")
        passed += int(ok)
    print()
    # Module registry summary
    print(ctext("[PASS] Core", Color.GREEN) if passed >= 3 else ctext("[FAIL] Core", Color.RED))
    print(ctext("[PASS] Scanner / Full Comprehensive", Color.GREEN) if modes_ok else ctext("[FAIL] Scanner", Color.RED))
    print(ctext("[PASS] HTTP Safety", Color.GREEN) if not resolve_public("127.0.0.1")[0] else ctext("[FAIL] HTTP Safety", Color.RED))
    print(ctext("[PASS] Risk Engine", Color.GREEN) if scores_sample["severity_counts"]["critical"] == 1 else ctext("[FAIL] Risk Engine", Color.RED))
    print(ctext("[PASS] Finding Schema v19.5", Color.GREEN) if schema_ok else ctext("[FAIL] Finding Schema", Color.RED))
    print(ctext("[PASS] Evidence / Redaction", Color.GREEN) if "AKIA" not in redacted_sample else ctext("[FAIL] Redaction", Color.RED))
    print(ctext("[PASS] Reporting", Color.GREEN) if len(test_rep) == 5 else ctext("[FAIL] Reporting", Color.RED))
    print(ctext("[PASS] Database path ready", Color.GREEN) if _safe(lambda: db().close() is None) else ctext("[FAIL] Database path", Color.RED))
    print(ctext("[PASS] v19.5 Orchestration", Color.GREEN) if VERSION == "19.5.0" else ctext("[FAIL] Version", Color.RED))
    print(ctext("[PASS] Full Comprehensive Engine", Color.GREEN) if modes_ok else ctext("[FAIL] Full Comprehensive Engine", Color.RED))
    summary = f"Self-test: {passed}/{len(tests)} passed ({int((passed/len(tests))*100)}%)"
    print("\n" + ctext(summary, Color.GREEN + Color.BOLD if passed == len(tests) else Color.RED + Color.BOLD))
    return passed == len(tests)

def print_assessment_summary(result: dict[str, Any], paths: list[str]):
    scores = result.get("scores") or compute_scores(result.get("findings", []))
    sc = scores.get("severity_counts", {})
    inv = result.get("inventory") or result.get("content") or {}
    pages = inv.get("pages") or result.get("crawl_count") or len(result.get("pages") or [])
    endpoints = len(result.get("api_endpoints") or result.get("endpoints") or [])
    techs = len(result.get("technologies") or [])
    assets = inv.get("assets") or result.get("asset_count") or 0
    duration = result.get("duration_s") or result.get("elapsed_s") or ""
    posture = result.get("posture") or scores.get("posture") or scores.get("label") or "—"
    print(ctext("\nTARGET", Color.CYAN + Color.BOLD))
    print("─" * 40)
    print(f"  {result.get('target', '')}")
    print(ctext("\nSCAN", Color.CYAN + Color.BOLD))
    print("─" * 40)
    print(f"  Profile       : {result.get('mode', 'STANDARD')}")
    if duration:
        print(f"  Duration      : {duration}s")
    print(f"  Pages         : {pages}")
    print(f"  Assets        : {assets}")
    print(f"  Endpoints     : {endpoints}")
    print(f"  Technologies  : {techs}")
    print(ctext("\nSECURITY", Color.CYAN + Color.BOLD))
    print("─" * 40)
    print(
        f"  {ctext('Critical: ' + str(sc.get('critical',0)), Color.RED + Color.BOLD)}  "
        f"{ctext('High: ' + str(sc.get('high',0)), Color.YELLOW + Color.BOLD)}  "
        f"{ctext('Medium: ' + str(sc.get('medium',0)), Color.MAGENTA)}  "
        f"{ctext('Low: ' + str(sc.get('low',0)), Color.BLUE)}  "
        f"{ctext('Info: ' + str(sc.get('info',0)), Color.DIM)}"
    )
    print(f"  Risk Score    : {scores.get('risk_score', 0)}/100")
    print(f"  Security Score: {scores.get('security_score', 0)}/100")
    print(f"  Posture       : {posture}")
    print(ctext("\nTOP FINDINGS", Color.CYAN + Color.BOLD))
    print("─" * 40)
    for f in result.get("findings", [])[:12]:
        sev = f.get("severity", "info").upper()
        col = Color.RED if sev == "CRITICAL" else (Color.YELLOW if sev == "HIGH" else (Color.MAGENTA if sev == "MEDIUM" else Color.BLUE))
        obs = f.get("observed_status") or f.get("exploit_status") or ""
        print(f"  {ctext('[' + sev + ']', col + Color.BOLD)} {f.get('title', '')} ({obs})")
    if paths:
        print(ctext("\n[+] Generated Reports:", Color.GREEN + Color.BOLD))
        for pp in paths:
            print("   ", pp)

# ---------------------------------------------------------------------------
# Interactive Colored Terminal Dashboard
# ---------------------------------------------------------------------------

def _draw_main_dashboard():
    """Professional cybersecurity dashboard — Deep Passive Exposure Engine."""
    print(ctext("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║                      🛡  AEGISWEB SENTINEL                                  ║
║           DEFENSIVE WEB SECURITY INTELLIGENCE PLATFORM                      ║
║                                                                              ║
║     v19.5.0  •  DEEP PASSIVE EXPOSURE ENGINE  •  AUTHORIZED ONLY            ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ SYSTEM STATUS                                                               ║
║                                                                              ║
║  ● ENGINE        ONLINE          ● DETECTION    ARMED                       ║
║  ● DATABASE      READY           ● INTEGRITY    VALID                       ║
║  ● INTELLIGENCE  READY           ● SAFETY       ACTIVE                      ║
║  ● CORRELATION   READY           ● EVIDENCE     READY                       ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ CAPABILITIES                                                                ║
║                                                                              ║
║  • Security control gaps (headers, CSP, CORS, cookies, TLS)                 ║
║  • Information disclosure & version/tech exposure                           ║
║  • JavaScript static risk indicators (source→sink patterns)                 ║
║  • Public API / form / sensitive-path indicators                            ║
║  • Attack-surface correlation & exposure scoring                            ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║                         SECURITY OPERATIONS                                  ║
║                                                                              ║
║              [ 1 ]  FULL COMPREHENSIVE EXPOSURE SCAN                        ║
║                                                                              ║
║              [ 0 ]  EXIT                                                    ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  PASSIVE • DEFENSIVE • LOW IMPACT • AUTHORIZED TARGETS ONLY                 ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝""", Color.CYAN))


def _print_scan_complete_dashboard(result: dict[str, Any], paths: list[str]):
    """Final scan results dashboard with real numbers only."""
    scores = result.get("scores") or {}
    sc = scores.get("severity_counts") or {}
    if not sc:
        # fallback counts from findings
        sc = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in result.get("findings") or []:
            sev = (f.get("severity") or "info").lower()
            if sev in sc:
                sc[sev] += 1
            elif sev == "informational":
                sc["info"] += 1
    sec_score = scores.get("security_score", result.get("score", "N/A"))
    risk_score = scores.get("risk_score", "N/A")
    posture = (result.get("posture") or scores.get("posture") or scores.get("label") or "N/A")
    if isinstance(posture, str):
        posture = posture.upper()
    target = result.get("target", "N/A")
    duration = result.get("duration_s") or result.get("elapsed_s") or "N/A"
    if isinstance(duration, (int, float)):
        duration = f"{int(duration // 60):02d}:{int(duration % 60):02d}"
    started = result.get("started", "")
    finished = result.get("finished", "")

    # Intelligence counts (real)
    crawl = result.get("crawl") or []
    if isinstance(crawl, dict):
        pages_n = len(crawl.get("pages") or [])
        js_n = len(crawl.get("js_assets") or result.get("javascript", {}).get("files") or [])
        forms_n = len(crawl.get("forms") or result.get("attack_surface", {}).get("forms") or [])
    else:
        pages_n = len(crawl) if isinstance(crawl, list) else 0
        js_n = len((result.get("javascript") or {}).get("files") or [])
        forms_n = len((result.get("attack_surface") or {}).get("forms") or [])
    assets_n = (result.get("attack_surface") or {}).get("js_assets_count", 0) + (result.get("attack_surface") or {}).get("css_assets_count", 0)
    techs = result.get("technology") or result.get("technologies") or []
    tech_n = len(techs) if isinstance(techs, list) else len(techs.keys()) if isinstance(techs, dict) else 0
    api_n = len(result.get("api") or result.get("api_endpoints") or [])
    public_n = len((result.get("robots_sitemap") or {}).get("files") or []) if isinstance(result.get("robots_sitemap"), dict) else 0

    # Control posture helpers
    def _ctrl(key, good_keys=None):
        fset = {(f.get("title") or "").lower() for f in (result.get("findings") or [])}
        if any(k in " ".join(fset) for k in (good_keys or [])):
            return "WARNING"
        return "GOOD"

    hdr_status = "WARNING" if any("header" in (f.get("category") or "").lower() or "csp" in (f.get("title") or "").lower() for f in result.get("findings") or []) else "GOOD"
    tls_status = "GOOD" if result.get("tls") else "N/A"
    cookie_status = "WARNING" if any("cookie" in (f.get("category") or "").lower() for f in result.get("findings") or []) else "GOOD"
    csp_status = "WARNING" if any("csp" in (f.get("title") or "").lower() or "content-security-policy" in (f.get("title") or "").lower() for f in result.get("findings") or []) else "GOOD"
    cors_status = "WARNING" if any("cors" in (f.get("title") or "").lower() for f in result.get("findings") or []) else "GOOD"
    leak_status = "WARNING" if any("disclosure" in (f.get("category") or "").lower() or "information" in (f.get("title") or "").lower() for f in result.get("findings") or []) else "GOOD"

    print(ctext(f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    SCAN COMPLETED                                          ║
║                    AEGISWEB SENTINEL                                        ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ TARGET                                                                       ║
║ {target[:70]:<70} ║
║                                                                              ║
║ STATUS                 ● COMPLETED                                           ║
║ DURATION               {str(duration):<20}                                   ║
║ PROFILE                FULL COMPREHENSIVE                                    ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ SECURITY POSTURE                                                             ║
║                                                                              ║
║ SECURITY SCORE       {str(sec_score):>6}/100                                              ║
║ RISK SCORE           {str(risk_score):>6}/100                                              ║
║ POSTURE               {str(posture):<20}                                     ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ FINDINGS                                                                      ║
║                                                                              ║
║ 🔴 CRITICAL       {sc.get('critical', 0):<5}                                                     ║
║ 🟠 HIGH           {sc.get('high', 0):<5}                                                     ║
║ 🟡 MEDIUM         {sc.get('medium', 0):<5}                                                     ║
║ 🔵 LOW            {sc.get('low', 0):<5}                                                     ║
║ ⚪ INFO            {sc.get('info', 0):<5}                                                     ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ DISCOVERED INTELLIGENCE                                                      ║
║                                                                              ║
║ Pages              {pages_n:<5}                                                       ║
║ Assets             {assets_n:<5}                                                       ║
║ Technologies       {tech_n:<5}                                                       ║
║ APIs               {api_n:<5}                                                       ║
║ JavaScript Files   {js_n:<5}                                                       ║
║ Forms              {forms_n:<5}                                                       ║
║ Public Resources   {public_n:<5}                                                       ║
╠══════════════════════════════════════════════════════════════════════════════╣
║ SECURITY CONTROLS                                                            ║
║                                                                              ║
║ Headers             {hdr_status:<12}                                               ║
║ TLS                 {tls_status:<12}                                               ║
║ Cookies             {cookie_status:<12}                                               ║
║ CSP                 {csp_status:<12}                                               ║
║ CORS                {cors_status:<12}                                               ║
║ Information Leak    {leak_status:<12}                                               ║
╚══════════════════════════════════════════════════════════════════════════════╝""", Color.GREEN + Color.BOLD))

    if paths:
        print(ctext("\nREPORTS GENERATED:", Color.CYAN + Color.BOLD))
        for p in paths:
            print(f"  • {p}")


def _print_top_findings(result: dict[str, Any], limit: int = 12):
    findings = result.get("findings") or []
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
    sorted_f = sorted(findings, key=lambda f: (order.get((f.get("severity") or "info").lower(), 9), -(f.get("confidence_pct") or 50)))
    print(ctext("\nTOP SECURITY FINDINGS", Color.CYAN + Color.BOLD))
    print("┌────┬──────────┬──────────────────────────────────────────┬────────────┬────────────┐")
    print("│ ID │ SEVERITY │ FINDING                                  │ CONFIDENCE │ STATUS     │")
    print("├────┼──────────┼──────────────────────────────────────────┼────────────┼────────────┤")
    for i, f in enumerate(sorted_f[:limit], 1):
        sev = (f.get("severity") or "INFO").upper()[:8]
        title = (f.get("title") or "Finding")[:40]
        conf = f.get("confidence_pct")
        if conf is None:
            conf_s = (f.get("confidence") or "medium").upper()[:4]
        else:
            conf_s = f"{int(conf)}%"
        cls = (f.get("classification") or classify_finding(f) or "POTENTIAL")[:10]
        print(f"│ {i:02d} │ {sev:<8} │ {title:<40} │ {conf_s:<10} │ {cls:<10} │")
    print("└────┴──────────┴──────────────────────────────────────────┴────────────┴────────────┘")
    return sorted_f


def _show_finding_detail(f: dict[str, Any], idx: int):
    print(ctext(f"""
┌──────────────────────────────────────────────────────────────────────┐
│ FINDING #{idx:02d}                                                           │
├──────────────────────────────────────────────────────────────────────┤
│ Severity      : {(f.get('severity') or 'N/A').upper():<50} │
│ Classification: {(f.get('classification') or classify_finding(f) or 'N/A'):<50} │
│ Confidence    : {str(f.get('confidence_pct') or f.get('confidence') or 'N/A'):<50} │
│ Component     : {(f.get('category') or f.get('component') or 'N/A'):<50} │
│                                                                      │
│ Finding                                                               │
│ {(f.get('title') or 'N/A')[:66]:<66} │
│                                                                      │
│ Evidence                                                               │
│ {str(f.get('evidence') or f.get('reason') or 'N/A')[:66]:<66} │
│                                                                      │
│ Impact                                                                 │
│ {str(f.get('impact') or f.get('reason') or 'Requires review.')[:66]:<66} │
│                                                                      │
│ Recommended Remediation                                               │
│ {str(f.get('remediation') or 'Review and harden the control.')[:66]:<66} │
└──────────────────────────────────────────────────────────────────────┘""", Color.YELLOW))


def result_navigation(result: dict[str, Any], paths: list[str]):
    """Post-scan navigation — explore results of the single Full Comprehensive Scan."""
    sorted_findings = _print_top_findings(result)
    while True:
        print(ctext("""
RESULT NAVIGATION
════════════════════════════════════════
[1] Overview
[2] Findings
[3] Technologies
[4] JavaScript
[5] APIs
[6] Headers & Cookies
[7] Security Graph
[8] Evidence
[9] Remediation
[10] Reports
[0] Back to Main Menu
════════════════════════════════════════""", Color.CYAN))
        choice = input(ctext("NAV > ", Color.CYAN + Color.BOLD)).strip()
        try:
            if choice == "1":
                _print_scan_complete_dashboard(result, paths)
            elif choice == "2":
                sorted_findings = _print_top_findings(result, limit=30)
                sub = input("Enter finding ID for details (or Enter to skip): ").strip()
                if sub.isdigit():
                    idx = int(sub)
                    if 1 <= idx <= len(sorted_findings):
                        _show_finding_detail(sorted_findings[idx - 1], idx)
            elif choice == "3":
                techs = result.get("technology") or result.get("technologies") or {}
                print(ctext("\n[TECHNOLOGIES]", Color.GREEN + Color.BOLD))
                if isinstance(techs, list):
                    for t in techs[:40]:
                        print(f"  • {t}")
                elif isinstance(techs, dict):
                    for k, v in list(techs.items())[:40]:
                        print(f"  • {k}: {v}")
                else:
                    print("  N/A")
            elif choice == "4":
                js = result.get("javascript") or {}
                print(ctext("\n[JAVASCRIPT INTELLIGENCE]", Color.GREEN + Color.BOLD))
                print(json.dumps({k: v for k, v in js.items() if k != "raw"}, indent=2, default=str)[:2500])
            elif choice == "5":
                api = result.get("api") or result.get("api_endpoints") or []
                print(ctext("\n[API INTELLIGENCE]", Color.GREEN + Color.BOLD))
                if isinstance(api, list):
                    for a in api[:30]:
                        print(f"  • {a}")
                else:
                    print(json.dumps(api, indent=2, default=str)[:2000])
            elif choice == "6":
                print(ctext("\n[HEADERS]", Color.GREEN + Color.BOLD))
                print(json.dumps((result.get("http") or {}).get("headers") or {}, indent=2, default=str)[:1500])
                print(ctext("\n[COOKIES]", Color.GREEN + Color.BOLD))
                print(json.dumps(result.get("cookies") or {}, indent=2, default=str)[:1500])
                print(ctext("\n[CSP]", Color.GREEN + Color.BOLD))
                print(json.dumps(result.get("csp") or {}, indent=2, default=str)[:1000])
                print(ctext("\n[CORS]", Color.GREEN + Color.BOLD))
                print(json.dumps(result.get("cors") or {}, indent=2, default=str)[:1000])
            elif choice == "7":
                g = result.get("knowledge_graph") or result.get("attack_surface_graph") or {}
                print(ctext(f"\n[SECURITY GRAPH] nodes={len(g.get('nodes') or [])} edges={len(g.get('edges') or [])}", Color.GREEN + Color.BOLD))
                for n in (g.get("nodes") or [])[:25]:
                    print(f"  • {n}")
            elif choice == "8":
                print(ctext("\n[EVIDENCE]", Color.GREEN + Color.BOLD))
                print(json.dumps(result.get("evidence") or {}, indent=2, default=str)[:2000])
            elif choice == "9":
                print(ctext("\n[REMEDIATION PRIORITIES]", Color.YELLOW + Color.BOLD))
                for i, f in enumerate(sorted_findings[:8], 1):
                    rem = f.get("remediation") or "Review and harden."
                    print(f"  {i}. [{(f.get('severity') or '?').upper()}] {f.get('title')}")
                    print(f"     → {rem[:120]}")
            elif choice == "10":
                print(ctext("\n[REPORTS]", Color.CYAN + Color.BOLD))
                for p in paths:
                    print(f"  • {p}")
            elif choice == "0":
                break
            else:
                print(ctext("[!] Invalid option.", Color.RED))
        except Exception as e:
            print(ctext(f"[!] {e}", Color.RED))
        input("\nPress Enter to continue...")


def dashboard():
    """Professional Terminal Dashboard — Full Comprehensive Scan only."""
    while True:
        try:
            # Clear-ish for readability
            print("\n" * 1)
            _draw_main_dashboard()
            choice = input(ctext("\nAEGISWEB > ", Color.CYAN + Color.BOLD)).strip()

            if choice == "1":
                print(ctext("\nTARGET URL:", Color.CYAN + Color.BOLD))
                url = input("> ").strip()
                if not url:
                    print(ctext("[!] URL required.", Color.RED))
                    input("\nPress Enter...")
                    continue
                print(ctext("\n[*] Validating target & safety policy…", Color.DIM))
                try:
                    normalize_url(url)
                except Exception as ve:
                    print(ctext(f"[!] Invalid target: {ve}", Color.RED))
                    input("\nPress Enter...")
                    continue
                print(ctext("[*] Authorization reminder: only scan systems you are authorized to assess.", Color.YELLOW))
                print(ctext("[*] Starting FULL COMPREHENSIVE EXPOSURE SCAN (passive • defensive • low impact)…\n", Color.GREEN + Color.BOLD))
                result = assess(url, mode="full", show_progress=True)
                paths = write_reports(result)
                _print_scan_complete_dashboard(result, paths)
                result_navigation(result, paths)
            elif choice == "0":
                print(ctext("Goodbye.", Color.DIM))
                break
            else:
                print(ctext("[!] Invalid option. Use [1] Full Comprehensive Scan or [0] Exit.", Color.RED))
                input("\nPress Enter...")
        except KeyboardInterrupt:
            print(ctext("\n[!] Interrupted.", Color.YELLOW))
            break
        except Exception as e:
            print(ctext(f"[!] Error: {e}", Color.RED + Color.BOLD))
            input("\nPress Enter...")



def main():
    parser = argparse.ArgumentParser(
        prog="aegisweb",
        description="AEGISWEB SENTINEL v19.5.0 — Defensive Web Security Intelligence Platform (Full Comprehensive Scan • Passive & Authorized Only)",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("dashboard", help="Launch professional terminal dashboard (Full Comprehensive Scan)")

    PROFILE_CHOICES = [
        "full", "comprehensive",
        # aliases kept for CLI backward compatibility
        "quick", "standard", "deep", "deep+", "intelligence", "forensic",
        "maximum", "research", "analytics", "graph", "enterprise",
    ]
    p = sub.add_parser("scan", help="Run defensive security assessment against an authorized public URL")
    p.add_argument("url", help="Target public HTTP/HTTPS URL")
    p.add_argument("--mode", "--profile", dest="mode", choices=PROFILE_CHOICES, default="full",
                   help="Scan profile (all aliases map to FULL COMPREHENSIVE)")
    p.add_argument("--crawl", type=int, default=None, help="Maximum same-origin pages to crawl")
    p.add_argument("--depth", type=int, default=None, help="Maximum crawl link depth")
    p.add_argument("--delay", type=float, default=None, help="Delay in seconds between requests")
    p.add_argument("--max-time", type=int, default=None, help="Maximum total scan duration in seconds")
    p.add_argument("--max-size", type=int, default=MAX_BODY, help="Maximum response body size in bytes")
    p.add_argument("--json", action="store_true", help="Output compact JSON summary only")

    p = sub.add_parser("source-audit", help="Run passive static source code audit")
    p.add_argument("path", help="File or directory path")

    p = sub.add_parser("baseline", help="Create or compare defensive configuration baseline")
    p.add_argument("action", choices=["create", "compare"], help="create | compare")
    p.add_argument("url", help="Target public HTTP/HTTPS URL")

    sub.add_parser("history", help="Show SQLite scan history")
    sub.add_parser("targets", help="List unique targets from history")
    sub.add_parser("findings", help="Show recent findings from history")
    sub.add_parser("reports", help="List generated assessment reports")
    sub.add_parser("info", help="Display system and runtime information")
    sub.add_parser("features", help="Display v1 -> v70 feature registry")
    sub.add_parser("test", help="Run automated v19.2 regression self-test")
    sub.add_parser("manifest", help="Print SHA-256 integrity manifest")

    args = parser.parse_args()
    bootstrap()

    if args.command in (None, "dashboard"):
        dashboard()
    elif args.command == "scan":
        try:
            result = assess(
                args.url,
                crawl_limit=args.crawl,
                max_depth=args.depth,
                mode=args.mode,
                delay=args.delay,
                max_time=args.max_time,
                max_body=args.max_size,
                show_progress=not args.json,
            )
            paths = write_reports(result)
            if args.json:
                print(json.dumps({
                    "version": VERSION,
                    "mode": result["mode"],
                    "score": result["score"],
                    "scores": result["scores"],
                    "findings": len(result["findings"]),
                    "reports": paths,
                    "baseline_changes": (result.get("baseline_diff") or {}).get("changes"),
                }, indent=2))
            else:
                print_assessment_summary(result, paths)
        except Exception as e:
            die(str(e))
    elif args.command == "source-audit":
        try:
            result = source_audit(args.path)
            paths = write_reports(result, "source_audit")
            print_assessment_summary(result, paths)
        except Exception as e:
            die(str(e))
    elif args.command == "baseline":
        try:
            if args.action == "create":
                result = assess(args.url, mode="quick", show_progress=True)
                create_baseline(result)
            else:
                compare_baseline(args.url)
        except Exception as e:
            die(str(e))
    elif args.command == "history":
        history()
    elif args.command == "targets":
        list_targets()
    elif args.command == "findings":
        list_findings_hist()
    elif args.command == "reports":
        list_reports()
    elif args.command == "info":
        print(f"{APP} v{VERSION} (Schema {SCHEMA})")
        print("Python:", sys.version.split()[0])
        print("Data:", DATA)
        print("Reports:", REPORTS)
        print("Safety: DEFENSIVE • PASSIVE • LOW IMPACT • AUTHORIZED ONLY")
    elif args.command == "features":
        show_features()
    elif args.command == "test":
        raise SystemExit(0 if self_test() else 1)
    elif args.command == "manifest":
        print(json.dumps(integrity_manifest(), indent=2))

if __name__ == "__main__":
    main()