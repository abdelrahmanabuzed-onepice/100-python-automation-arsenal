#!/usr/bin/env python3
"""
HTTP/HTTPS SLA Latency, TLS & Security Header Inspector
=======================================================
Profiles web endpoint SLA health, network latency breakdowns, TLS certificate life,
and core HTTP security headers while enforcing [REDACTED-IP] privacy protection.

Keywords: http monitor, ssl certificate check, ttfb latency, website uptime, sla profiler
"""

import argparse
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

_CORE_SEC_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)

_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_USERINFO_RE = re.compile(r"(https?://)[^/\s:@]+:[^/\s@]+@")


def _redact_sensitive(text: str) -> str:
    """Scrub URL userinfo credentials and non-private IPv4 tokens ([REDACTED-IP])."""
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-CREDENTIAL]@", text)

    def _sub(match: re.Match[str]) -> str:
        tok = match.group(0)
        try:
            addr = ipaddress.IPv4Address(tok)
        except ValueError:
            return tok
        if any(addr in net for net in _PRIVATE_NETS if net.version == 4):
            return tok
        return "[REDACTED-IP]"

    return _IPV4_RE.sub(_sub, cleaned)


def _strip_crlf(value: str) -> str:
    return re.sub(r"[\r\n\x00]+", "", value)


def inspect_ssl_certificate(
    hostname: str,
    port: int = 443,
    timeout: float = 4.0,
    existing_ssock: Optional[Any] = None,
) -> Dict[str, Any]:
    """Retrieve and parse remote SSL certificate details (reuses existing TLS socket if provided)."""
    context = ssl.create_default_context()
    cert_info: Dict[str, Any] = {
        "hostname": _redact_sensitive(hostname),
        "valid": False,
        "issuer": "Unknown",
        "subject": "Unknown",
        "expires_utc": None,
        "days_remaining": 0,
        "tls_version": "Unknown",
        "error": None,
    }

    def parse_cert(cert: dict, version: str) -> None:
        cert_info["tls_version"] = version
        exp_str = cert.get("notAfter")
        if exp_str:
            exp_date = datetime.strptime(exp_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            now_utc = datetime.now(timezone.utc)
            days_left = (exp_date - now_utc).days
            cert_info["expires_utc"] = exp_date.isoformat()
            cert_info["days_remaining"] = days_left
            cert_info["valid"] = days_left > 0

        for item in cert.get("issuer", ()):
            for k, v in item:
                if k in ("organizationName", "commonName"):
                    cert_info["issuer"] = v
                    break

        for item in cert.get("subject", ()):
            for k, v in item:
                if k == "commonName":
                    cert_info["subject"] = v
                    break

    try:
        if existing_ssock is not None:
            cert = existing_ssock.getpeercert()
            if cert:
                parse_cert(cert, existing_ssock.version() or "Unknown")
        else:
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        parse_cert(cert, ssock.version() or "Unknown")
    except Exception as e:
        cert_info["error"] = _redact_sensitive(str(e))

    return cert_info


def audit_response_headers(raw_header_block: str) -> Dict[str, Any]:
    """Parse HTTP response headers and evaluate core defensive security header presence."""
    present_map: Dict[str, str] = {}
    for line in raw_header_block.split("\r\n")[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        present_map[k.strip().lower()] = _redact_sensitive(v.strip())

    present = [h for h in _CORE_SEC_HEADERS if h in present_map]
    missing = [h for h in _CORE_SEC_HEADERS if h not in present_map]
    return {
        "present": present,
        "missing": missing,
        "score": round((len(present) / len(_CORE_SEC_HEADERS)) * 100),
        "server": present_map.get("server", ""),
    }


def profile_http_endpoint(url: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Profile latency milestones, SSL status, and security headers for an HTTP/HTTPS endpoint."""
    raw_url = (url or "").strip()
    if raw_url and not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    hostname = _strip_crlf(parsed.hostname or "")
    scheme = (parsed.scheme or "https").lower()
    safe_timeout = max(0.2, min(float(timeout), 30.0))

    metrics: Dict[str, Any] = {
        "url": _redact_sensitive(raw_url),
        "hostname": _redact_sensitive(hostname),
        "status_code": 0,
        "dns_ms": 0.0,
        "tcp_ms": 0.0,
        "tls_ms": 0.0,
        "ttfb_ms": 0.0,
        "total_ms": 0.0,
        "ssl": None,
        "security_headers": None,
        "error": None,
    }

    if not hostname:
        metrics["error"] = "Invalid URL: missing hostname"
        return metrics

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        metrics["error"] = "Invalid URL: bad port"
        return metrics

    path = _strip_crlf(parsed.path or "/")
    if parsed.query:
        path += f"?{_strip_crlf(parsed.query)}"

    # 1. DNS Timing
    t0 = time.perf_counter()
    try:
        ip = socket.gethostbyname(hostname)
        t_dns = time.perf_counter()
        metrics["dns_ms"] = round((t_dns - t0) * 1000, 2)
    except Exception as e:
        metrics["error"] = _redact_sensitive(f"DNS lookup failed: {e}")
        return metrics

    # 2. TCP Timing
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(safe_timeout)
    t_start_tcp = time.perf_counter()
    try:
        sock.connect((ip, port))
        t_connected = time.perf_counter()
        metrics["tcp_ms"] = round((t_connected - t_start_tcp) * 1000, 2)
    except Exception as e:
        metrics["error"] = _redact_sensitive(f"TCP connection failed: {e}")
        sock.close()
        return metrics

    client_sock = sock

    # 3. TLS Handshake Timing (if https)
    if scheme == "https":
        t_start_tls = time.perf_counter()
        try:
            ctx = ssl.create_default_context()
            client_sock = ctx.wrap_socket(sock, server_hostname=hostname)
            t_tls_done = time.perf_counter()
            metrics["tls_ms"] = round((t_tls_done - t_start_tls) * 1000, 2)
            metrics["ssl"] = inspect_ssl_certificate(hostname, port, safe_timeout, existing_ssock=client_sock)
        except Exception as e:
            metrics["error"] = _redact_sensitive(f"TLS handshake failed: {e}")
            client_sock.close()
            return metrics

    # 4. Request / TTFB / Response Headers
    default_port = 443 if scheme == "https" else 80
    host_header = hostname if port == default_port else f"{hostname}:{port}"
    t_start_req = time.perf_counter()
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: ArsenalHTTP/1.0\r\n"
        f"Connection: close\r\n\r\n"
    )
    try:
        client_sock.sendall(req.encode("utf-8"))
        chunks: List[bytes] = []
        first_chunk = client_sock.recv(4096)
        t_first_byte = time.perf_counter()
        metrics["ttfb_ms"] = round((t_first_byte - t_start_req) * 1000, 2)
        if first_chunk:
            chunks.append(first_chunk)

        total_read = len(first_chunk)
        while total_read < 262144:
            nxt = client_sock.recv(8192)
            if not nxt:
                break
            chunks.append(nxt)
            total_read += len(nxt)

        t_end = time.perf_counter()
        metrics["total_ms"] = round((t_end - t0) * 1000, 2)

        raw_text = b"".join(chunks).decode("latin-1", errors="ignore")
        header_block = raw_text.split("\r\n\r\n", 1)[0]
        first_line = header_block.split("\r\n", 1)[0]
        parts = first_line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            metrics["status_code"] = int(parts[1])
        metrics["security_headers"] = audit_response_headers(header_block)

    except Exception as e:
        metrics["error"] = _redact_sensitive(f"HTTP transfer error: {e}")
    finally:
        client_sock.close()

    return metrics


def main():
    parser = argparse.ArgumentParser(
        description="HTTP/HTTPS SLA Latency, TLS & Security Header Inspector"
    )
    parser.add_argument("urls", nargs="+", help="One or more URLs to profile")
    parser.add_argument("--timeout", type=float, default=6.0,
                        help="Request timeout in seconds (default: 6.0)")
    parser.add_argument("--out", type=str, default=None,
                        help="Write JSON output to file")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")

    args = parser.parse_args()
    results = [profile_http_endpoint(u, timeout=args.timeout) for u in args.urls]
    payload = results if len(results) > 1 else results[0]

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    print("\n" + "=" * 86)
    print(f"{'Target URL':<28} | {'Status':<6} | {'DNS':<8} | {'TCP':<8} | {'TLS':<8} | {'TTFB':<8} | {'Total'}")
    print("=" * 86)

    for r in results:
        if r.get("error"):
            print(f"{r['url']:<28} | ERROR  | {r['error']}")
            continue

        st = str(r["status_code"])
        print(
            f"{r['url']:<28} | {st:<6} | {r['dns_ms']:>6.1f}ms | {r['tcp_ms']:>6.1f}ms | "
            f"{r['tls_ms']:>6.1f}ms | {r['ttfb_ms']:>6.1f}ms | {r['total_ms']:>6.1f}ms"
        )
        hdrs = r.get("security_headers") or {}
        if hdrs:
            print(f"   -> Security Headers: {hdrs.get('score', 0)}% ({len(hdrs.get('present', []))}/5 present)")
        if r.get("ssl") and not r["ssl"].get("error"):
            ssl_data = r["ssl"]
            status_tag = f"[OK: {ssl_data['days_remaining']} days left]" if ssl_data["valid"] else "[EXPIRED]"
            print(f"   -> SSL Cert: {ssl_data['issuer']} | TLS: {ssl_data['tls_version']} {status_tag}")
    print("=" * 86)


if __name__ == "__main__":
    main()
