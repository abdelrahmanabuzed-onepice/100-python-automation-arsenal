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
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\]")
_BARE_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15})(?![A-Za-z0-9:.])")
_URL_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{0,15}://)([^/\s@]+@)")
_BEARER_RE = re.compile(
    r"(?i)("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|Api-Key)[\"']?\s*:\s*[\"']?"
    r"|\bBearer\s+"
    r"|\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token)\s+\[REDACTED\b)([^\s,;'\"]+)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)((?:--|\b)(?:password|passwd|pwd|secret|secret[_-]?key|client[_-]?secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|refresh[_-]?token|x-goog-api-key|token)[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED\b)([^\s,;'\"]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{16,}|SG\.[A-Za-z0-9._-]{12,}|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\r\n\s\"']+)"
)
_BLOCKED_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data"}
_ALIBABA_IMDS_IP = ipaddress.IPv4Address("100.100.100.200")
_EC2_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")


def _is_blocked_imds_or_unspecified(host_or_ip: str) -> bool:
    clean = (host_or_ip or "").strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_unspecified or addr.is_link_local or addr == _ALIBABA_IMDS_IP or addr == _EC2_IPV6_IMDS


def _is_local_ip(addr: Any) -> bool:
    if addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return any(addr.ipv4_mapped in net for net in _PRIVATE_NETS if net.version == 4)
        return any(addr in net for net in _PRIVATE_NETS if net.version == 6)
    return any(addr in net for net in _PRIVATE_NETS if net.version == 4)


def _redact_sensitive(text: str) -> str:
    """Scrub URL credentials, tokens, paths, and public IPv4/IPv6 addresses ([REDACTED-IP])."""
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-CREDENTIAL]@", text)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED-CREDENTIAL]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED-CREDENTIAL]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED-CREDENTIAL]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _sub_v6(match: re.Match[str]) -> str:
        tok = match.group(1)
        try:
            addr = ipaddress.ip_address(tok)
        except ValueError:
            return match.group(0)
        return match.group(0) if _is_local_ip(addr) else "[REDACTED-IP]"

    def _sub(match: re.Match[str]) -> str:
        tok = match.group(0)
        try:
            addr = ipaddress.IPv4Address(tok)
        except ValueError:
            return tok
        return tok if _is_local_ip(addr) else "[REDACTED-IP]"

    cleaned = _BRACKETED_IPV6_RE.sub(_sub_v6, cleaned)
    cleaned = _BARE_IPV6_RE.sub(_sub_v6, cleaned)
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
    csp_val = present_map.get("content-security-policy", "").lower()
    ref_val = present_map.get("referrer-policy", "").strip().lower()
    cors_wildcard_credentials = (
        present_map.get("access-control-allow-origin", "").strip() == "*"
        and present_map.get("access-control-allow-credentials", "").strip().lower() == "true"
    )
    return {
        "present": present,
        "missing": missing,
        "score": round((len(present) / len(_CORE_SEC_HEADERS)) * 100),
        "server": present_map.get("server", ""),
        "cors_wildcard_credentials": cors_wildcard_credentials,
        "csp_unsafe": ("'unsafe-inline'" in csp_val or "'unsafe-eval'" in csp_val) if csp_val else False,
        "referrer_unsafe": ref_val == "unsafe-url",
    }


def profile_http_endpoint(url: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Profile latency milestones, SSL status, and security headers for an HTTP/HTTPS endpoint."""
    raw_url = (url or "").strip()
    low_raw = raw_url.lower()
    if any(ch in raw_url for ch in ("\r", "\n", "\x00")) or "%0d" in low_raw or "%0a" in low_raw or "%00" in low_raw:
        return {
            "url": _redact_sensitive(_strip_crlf(raw_url)),
            "hostname": "",
            "status_code": 0,
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 0.0,
            "total_ms": 0.0,
            "ssl": None,
            "security_headers": None,
            "error": "URL contains forbidden CR/LF/NUL control characters.",
        }

    if raw_url:
        if "://" in raw_url:
            scheme_prefix = raw_url.split("://", 1)[0].strip().lower()
            if scheme_prefix not in ("http", "https"):
                return {
                    "url": _redact_sensitive(_strip_crlf(raw_url)),
                    "hostname": "",
                    "status_code": 0,
                    "dns_ms": 0.0,
                    "tcp_ms": 0.0,
                    "tls_ms": 0.0,
                    "ttfb_ms": 0.0,
                    "total_ms": 0.0,
                    "ssl": None,
                    "security_headers": None,
                    "error": f"Unsupported URL scheme {scheme_prefix!r}; only http/https allowed.",
                }
        else:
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
    host_low = hostname.strip("[]").rstrip(".").lower()
    if host_low in _BLOCKED_METADATA_HOSTS or host_low.endswith((".internal", ".onion")) or _is_blocked_imds_or_unspecified(host_low):
        metrics["error"] = f"Blocked cloud metadata, restricted, or unspecified target: {_redact_sensitive(hostname)}"
        return metrics

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        metrics["error"] = "Invalid URL: bad port"
        return metrics

    path = _strip_crlf(parsed.path or "/")
    if parsed.query:
        path += f"?{_strip_crlf(parsed.query)}"

    # 1. DNS Timing (dual-stack IPv4 & IPv6 support)
    t0 = time.perf_counter()
    try:
        addr_infos = socket.getaddrinfo(hostname, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        family, socktype, proto, _canon, sockaddr = addr_infos[0]
        if _is_blocked_imds_or_unspecified(str(sockaddr[0])):
            metrics["error"] = f"Resolved IP '{_redact_sensitive(str(sockaddr[0]))}' blocked by cloud metadata/unspecified guard."
            return metrics
        t_dns = time.perf_counter()
        metrics["dns_ms"] = round((t_dns - t0) * 1000, 2)
    except Exception as e:
        metrics["error"] = _redact_sensitive(f"DNS lookup failed: {e}")
        return metrics

    # 2. TCP Timing
    sock = socket.socket(family, socktype, proto)
    sock.settimeout(safe_timeout)
    t_start_tcp = time.perf_counter()
    try:
        sock.connect(sockaddr)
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
    host_hdr = f"[{hostname}]" if ":" in hostname else hostname
    host_header = host_hdr if port == default_port else f"{host_hdr}:{port}"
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
