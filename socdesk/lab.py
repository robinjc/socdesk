"""Lab task agent for security checks against scoped 127.0.0.1 targets.

Check types: reachability, security headers, cookie flags, robots/sitemap,
TLS info (if https). Max 30 requests/run, 1 req/sec, 5s timeout.

Findings per check: evidence excerpt, severity, OWASP Top 10 category,
remediation, and a plain-English "what you just learned" section.

Results are saved to SQLite + markdown report in reports/.

STDLIB ONLY.
"""
from __future__ import annotations

import http.client
import re
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlparse

from .gate import DENY, NEEDS_APPROVAL, default_gate

# ── Constants ──────────────────────────────────────────────────────────────

MAX_REQUESTS_PER_RUN = 30
REQUEST_TIMEOUT = 5.0
REPORTS_DIR = Path("reports")

# OWASP Top 10 category per check area (subset)
OWASP_CATEGORIES = {
    "default": "A05:2021 Security Misconfiguration",
    "crypto": "A02:2021 Cryptographic Failures",
}


# ── Finding structure ──────────────────────────────────────────────────────

class Finding:
    """A single lab finding with the required fields."""

    def __init__(self, check_name, severity, owasp_category, evidence, remediation, what_learned):
        self.check_name = check_name
        self.severity = severity
        self.owasp_category = owasp_category
        self.evidence = evidence
        self.remediation = remediation
        self.what_learned = what_learned

    def to_dict(self):
        return {
            "check": self.check_name,
            "severity": self.severity,
            "owasp_category": self.owasp_category,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "what_learned": self.what_learned,
        }


# ── Low-level helpers ───────────────────────────────────────────────────────

def _is_loopback_ip(host: str) -> bool:
    """True only for literal 127.0.0.1 or ::1 (loopback)."""
    try:
        import ipaddress
        addr = ipaddress.ip_address(host)
        return addr.is_loopback
    except ValueError:
        return False


def _parse_target(url_str: str):
    """Parse a target URL. Returns dict or None if not loopback/http(s) with port."""
    try:
        p = urlparse(url_str)
    except Exception:
        return None
    if p.scheme not in ("http", "https"):
        return None
    if not p.hostname:
        return None
    if not _is_loopback_ip(p.hostname):
        return None
    # reject userinfo
    if p.username or p.password:
        return None
    port = p.port or (443 if p.scheme == "https" else 80)
    return {"host": p.hostname, "scheme": p.scheme, "port": port, "path": p.path or "/"}


def _make_conn(target: dict):
    """Create an http.client connection for the target (https → ssl context)."""
    host, port, scheme = target["host"], target["port"], target["scheme"]
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn_cls = http.client.HTTPSConnection
        kwargs = {"context": ctx}
    else:
        conn_cls = http.client.HTTPConnection
        kwargs = {}
    return conn_cls(host, port, timeout=REQUEST_TIMEOUT, **kwargs)


def _http_get(target: dict, path: str, method: str = "GET"):
    """Perform a simple HTTP GET. Returns (status, headers_dict, body_text)."""
    conn = _make_conn(target)
    try:
        conn.request(method, path, headers={"User-Agent": "SOC-Desk-Jarvis/1.0"})
        resp = conn.getresponse()
        raw = resp.read()
        headers = {}
        for k, v in resp.getheaders():
            headers.setdefault(k.lower(), v)
        body = raw.decode("utf-8", errors="replace")
        return resp.status, headers, body
    finally:
        try:
            conn.close()
        except Exception:
            pass


# ── Individual checks ───────────────────────────────────────────────────────

def check_reachability(target: dict) -> Finding:
    """Check that the target answers an HTTP request."""
    try:
        status, headers, body = _http_get(target, target["path"])
        return Finding(
            check_name="reachability",
            severity=("HIGH" if status >= 500 else "MEDIUM" if status >= 400 else "LOW" if status >= 300 else "INFO"),
            owasp_category=OWASP_CATEGORIES["default"],
            evidence=f"HTTP {status} {headers.get('server', 'unknown')} — response from {target['host']}:{target['port']}",
            remediation="Verify the service is intended to run on this host/port.",
            what_learned=f"Target {target['host']}:{target['port']} is reachable (status {status}).",
        )
    except Exception as e:
        return Finding(
            check_name="reachability",
            severity="INFO",
            owasp_category=OWASP_CATEGORIES["default"],
            evidence=f"Target unreachable: {e}",
            remediation="Confirm the target service is running and the port is open.",
            what_learned=f"Target {target['host']}:{target['port']} is unreachable (target down or port closed).",
        )


def check_security_headers(target: dict) -> list[Finding]:
    """Fetch the target and check security-related headers."""
    findings = []
    try:
        status, headers, body = _http_get(target, target["path"])

        # HSTS
        if "strict-transport-security" in headers:
            findings.append(Finding(
                check_name="HSTS",
                severity="INFO",
                owasp_category=OWASP_CATEGORIES["crypto"],
                evidence=f"Strict-Transport-Security: {headers['strict-transport-security']}",
                remediation="Keep HSTS; use max-age >= 31536000 and includeSubDomains.",
                what_learned="HSTS tells browsers to always use HTTPS for this host.",
            ))
        else:
            findings.append(Finding(
                check_name="HSTS missing",
                severity="MEDIUM",
                owasp_category=OWASP_CATEGORIES["crypto"],
                evidence="Strict-Transport-Security header not present",
                remediation="Add Strict-Transport-Security header with max-age=31536000; includeSubDomains.",
                what_learned="Without HSTS, browsers may allow HTTP fallback.",
            ))

        # Server banner
        if "server" in headers:
            findings.append(Finding(
                check_name="Server banner",
                severity="LOW",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence=f"Server: {headers['server']}",
                remediation="Hide server version: server_tokens off / reverse proxy.",
                what_learned=f"Server banner reveals {headers['server']}, which can fingerprint the software.",
            ))
        else:
            findings.append(Finding(
                check_name="Server banner absent",
                severity="INFO",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence="No Server header in response",
                remediation="Continue hiding the server header.",
                what_learned="Server header is not disclosed.",
            ))

        # Cookie flags (parse Set-Cookie header if present)
        set_cookies = headers.get("set-cookie")
        if set_cookies:
            cookies = [c.strip() for c in set_cookies.split(",") if c.strip()]
            for c in cookies:
                if "secure" not in c.lower():
                    findings.append(Finding(
                        check_name="Cookie missing Secure flag",
                        severity="HIGH",
                        owasp_category=OWASP_CATEGORIES["crypto"],
                        evidence=f"Set-Cookie without Secure: {c}",
                        remediation="Add 'Secure' attribute to cookies when over HTTPS.",
                        what_learned="Without Secure, cookies can be sent over plaintext HTTP.",
                    ))
                if "httponly" not in c.lower():
                    findings.append(Finding(
                        check_name="Cookie missing HttpOnly flag",
                        severity="MEDIUM",
                        owasp_category=OWASP_CATEGORIES["crypto"],
                        evidence=f"Set-Cookie without HttpOnly: {c}",
                        remediation="Add 'HttpOnly' to session cookies.",
                        what_learned="Without HttpOnly, JavaScript can read the cookie.",
                    ))
                if "samesite" not in c.lower():
                    findings.append(Finding(
                        check_name="Cookie missing SameSite attribute",
                        severity="LOW",
                        owasp_category=OWASP_CATEGORIES["default"],
                        evidence=f"Set-Cookie without SameSite: {c}",
                        remediation="Set SameSite=Lax or Strict.",
                        what_learned="Without SameSite, cross-site request forgery risk increases.",
                    ))
        else:
            findings.append(Finding(
                check_name="No Set-Cookie",
                severity="LOW",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence="No Set-Cookie headers in response",
                remediation="Verify whether cookies are needed; if yes, set with proper flags.",
                what_learned="No cookies set in response.",
            ))

        # Redirect check
        if "location" in headers:
            findings.append(Finding(
                check_name="Redirect present",
                severity="LOW",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence=f"302 redirect to {headers['location']}",
                remediation="Validate redirects and avoid open redirect patterns.",
                what_learned="The service responded with a redirect.",
            ))
        else:
            findings.append(Finding(
                check_name="No redirect",
                severity="INFO",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence="No Location header in response",
                remediation="None.",
                what_learned="No redirect on this path.",
            ))

        return findings
    except Exception as e:
        return [Finding(
            check_name="security_headers",
            severity="INFO",
            owasp_category=OWASP_CATEGORIES["default"],
            evidence=f"Could not check headers: {e}",
            remediation="Confirm target is reachable.",
            what_learned=f"Header check failed: {e}",
        )]


def check_cookies(target: dict) -> list[Finding]:
    """Explicit cookie flag check (subsumes security header cookie checks)."""
    findings = check_security_headers(target)
    return [f for f in findings if f.check_name in ("Cookie missing Secure flag", "Cookie missing HttpOnly flag", "Cookie missing SameSite attribute", "No Set-Cookie")]


def check_robots(target: dict) -> list[Finding]:
    """Fetch /robots.txt."""
    findings = []
    try:
        status, headers, body = _http_get(target, "/robots.txt")
        if status == 200:
            findings.append(Finding(
                check_name="robots.txt present",
                severity="INFO",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence=f"robots.txt found ({len(body)} bytes)",
                remediation="Review disallow rules.",
                what_learned="robots.txt controls crawler access.",
            ))
        else:
            findings.append(Finding(
                check_name="robots.txt absent",
                severity="LOW",
                owasp_category=OWASP_CATEGORIES["default"],
                evidence=f"robots.txt not found (status {status})",
                remediation="Consider adding robots.txt.",
                what_learned="robots.txt not found.",
            ))
    except Exception as e:
        findings.append(Finding(
            check_name="robots",
            severity="INFO",
            owasp_category=OWASP_CATEGORIES["default"],
            evidence=f"Could not fetch robots.txt: {e}",
            remediation="Confirm target reachable.",
            what_learned=f"robots.txt check failed: {e}",
        ))
    return findings


def check_tls_info(target: dict) -> list[Finding]:
    """If target is https, retrieve TLS cert info."""
    if target["scheme"] != "https":
        return []
    findings = []
    try:
        # use socket to grab cert
        ctx = ssl.create_default_context()
        with socket.socket() as s:
            s.settimeout(REQUEST_TIMEOUT)
            s.connect((target["host"], target["port"]))
            with ctx.wrap_socket(s, server_hostname=target["host"]) as ss:
                cert_der = ss.getpeercert(binary_form=True)
        if cert_der:
            pem = ssl.DER_cert_to_PEM_cert(cert_der)
            m = re.search(r"Not After: (.+)", pem)
            if m:
                findings.append(Finding(
                    check_name="TLS certificate expiry",
                    severity="LOW",
                    owasp_category=OWASP_CATEGORIES["crypto"],
                    evidence=f"Certificate expires: {m.group(1).strip()}",
                    remediation="Renew the certificate before expiry.",
                    what_learned="TLS certificate expiry must be monitored.",
                ))
            issuer_match = re.search(r"Issuer: (.+)", pem)
            if issuer_match:
                findings.append(Finding(
                    check_name="TLS certificate issuer",
                    severity="INFO",
                    owasp_category=OWASP_CATEGORIES["crypto"],
                    evidence=issuer_match.group(1).strip(),
                    remediation="Verify issuer is trusted CA.",
                    what_learned=f"Certificate issued by: {issuer_match.group(1).strip()}",
                ))
    except Exception as e:
        findings.append(Finding(
            check_name="tls_info",
            severity="INFO",
            owasp_category=OWASP_CATEGORIES["crypto"],
            evidence=f"Could not retrieve TLS info: {e}",
            remediation="Confirm valid TLS config.",
            what_learned=f"TLS check failed: {e}",
        ))
    return findings


# ── Lab runner ──────────────────────────────────────────────────────────────

def run_lab_checks(target_url: str, check_names: list[str], *,
                   approval_token: str | None = None, gate=None) -> list[Finding]:
    """Run the requested checks against a scoped target URL.

    check_names subset of: reachability, security_headers, cookies,
    robots, tls (tls only if https).

    Enforces (before any network request):
      * Gate.decide("active_lab", target) — DENY => ValueError, zero network;
        NEEDS_APPROVAL => a single-use token bound to the exact target +
        check list must be consumed atomically (UPDATE ... WHERE used=0,
        rowcount checked) before running.
      * Kill switch re-checked before every lab request; approval never
        overrides it.

    Also enforces: max 30 requests/run, 1 req/sec, 5s timeout.
    """
    target = _parse_target(target_url)
    if target is None:
        raise ValueError(f"Invalid or non-scoped lab target: {target_url!r}")

    gate = gate or default_gate()
    checks_param = ",".join(check_names)

    # Gate decision before ANY network request.
    decision = gate.decide("active_lab", target_url, checks=checks_param)
    if decision == DENY:
        raise ValueError(f"Lab target denied by gate: {target_url!r}")
    if decision == NEEDS_APPROVAL:
        if not approval_token:
            raise ValueError(f"Lab target requires single-use approval: {target_url!r}")
        if not gate.consume_approval(
            approval_token, "active_lab", target_url,
            params={"checks": checks_param},
        ):
            raise ValueError(
                f"Invalid, expired, or already-used approval for: {target_url!r}"
            )

    request_budget = MAX_REQUESTS_PER_RUN
    last_time = time.time()

    findings: list[Finding] = []

    for name in check_names:
        # Kill switch re-checked before every lab request; approval never overrides.
        if gate.kill_switch_on():
            raise ValueError("Lab halted: kill switch is active.")
        if request_budget <= 0:
            break

        # Enforce 1 req/sec (simple sleep between HTTP requests)
        elapsed = time.time() - last_time
        if elapsed < 1.0:
            time.sleep(1.0 - elapsed)

        if name == "reachability":
            f = check_reachability(target)
            findings.append(f)
            request_budget -= 1
            last_time = time.time()
        elif name == "security_headers":
            fs = check_security_headers(target)
            findings.extend(fs)
            request_budget -= 1
            last_time = time.time()
        elif name == "cookies":
            fs = check_cookies(target)
            findings.extend(fs)
            request_budget -= 1
            last_time = time.time()
        elif name == "robots":
            fs = check_robots(target)
            findings.extend(fs)
            request_budget -= 1
            last_time = time.time()
        elif name == "tls":
            fs = check_tls_info(target)
            findings.extend(fs)
            request_budget -= 1
            last_time = time.time()
        else:
            raise ValueError(f"Unknown check: {name!r}")

    return findings


# ── Report / persistence ────────────────────────────────────────────────────

def save_report(findings: list[Finding], command: str, target: str) -> Path:
    """Save findings as a markdown report in reports/."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    path = REPORTS_DIR / f"jarvis_lab_{ts}.md"

    lines = [
        f"# SOC Desk Jarvis Lab Report",
        f"**Command:** {command}",
        f"**Target:** {target}",
        f"**Generated:** {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "## Findings",
        "",
    ]

    if not findings:
        lines.append("- No findings (target unreachable or no checks run).")
    else:
        for i, f in enumerate(findings, 1):
            lines.append(f"### {i}. {f.check_name}")
            lines.append(f"- **Severity:** {f.severity}")
            lines.append(f"- **OWASP Category:** {f.owasp_category}")
            lines.append(f"- **Evidence:** {f.evidence}")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append(f"- **What you just learned:** {f.what_learned}")
            lines.append("")

    path.write_text("\n".join(lines))
    return path


__all__ = [
    "Finding",
    "check_reachability",
    "check_security_headers",
    "check_cookies",
    "check_robots",
    "check_tls_info",
    "run_lab_checks",
    "save_report",
    "MAX_REQUESTS_PER_RUN",
    "REQUEST_TIMEOUT",
]