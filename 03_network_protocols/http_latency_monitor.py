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
import math
import os
import re
import socket
import ssl
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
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
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
_UNSPECIFIED_V4_NET = ipaddress.ip_network("0.0.0.0/8")
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9_.-]+)?\]")
_BARE_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15}(?:%[A-Za-z0-9_.-]+)?)(?![A-Za-z0-9:.])")
_URL_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_BEARER_RE = re.compile(
    r"(?i)("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|(?<!-)\b(?:X-Goog-Api-Key|X-Api-Key|X-CSRF-Token|X-XSRF-Token|X-Auth-Token|Api-Key)[\"']?\s*:\s*[\"']?"
    r"|(?<!-)\bBearer\s+"
    r"|(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|csrf[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|token|password|passwd|pwd|pass|secret|auth)\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|csrf[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|token|password|passwd|pwd|pass|secret|auth)[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|x[-_]csrf[-_]token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|csrf[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|token|password|passwd|pwd|pass|secret|auth)[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s&,;'\"\]\)}]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\]\)}]+)"
)
_NONNUMERIC_PORT_USERINFO_RE = re.compile(r"(?i)(nonnumeric port:\s*['\"]?)(?!\[REDACTED\b)([^/'\"@\s]+@)")
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\)|\"|'|\s))([^\\/:*?\"<>|\r\n;\]},)]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;|,|\]|\}|\)|\"|'|\s))([^/\r\n\s\"';\]},)]+)"
)
_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
}
_ALIBABA_IMDS_IP = ipaddress.IPv4Address("100.100.100.200")
_AZURE_WIRESERVER_IP = ipaddress.IPv4Address("168.63.129.16")
_ORACLE_IMDS_IP = ipaddress.IPv4Address("192.0.0.192")
_EC2_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")


def _is_blocked_imds_or_unspecified(host_or_ip: str) -> bool:
    clean = (host_or_ip or "").strip().strip("[]").rstrip(".").split("%", 1)[0]
    if not clean or any(ch.isspace() for ch in clean):
        return False
    addr = None
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(clean))
        except OSError:
            return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_unspecified
        or (isinstance(addr, ipaddress.IPv4Address) and addr in _UNSPECIFIED_V4_NET)
        or addr.is_link_local
        or addr.is_multicast
        or addr in (_ALIBABA_IMDS_IP, _AZURE_WIRESERVER_IP, _ORACLE_IMDS_IP)
        or addr == _EC2_IPV6_IMDS
    )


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
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-CREDENTIAL]@", text)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-CREDENTIAL]@", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED-CREDENTIAL]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1[REDACTED-CREDENTIAL]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED-CREDENTIAL]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _sub_v6(match: re.Match[str]) -> str:
        tok = match.group(1).split("%", 1)[0]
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
    return re.sub(r"[\r\n\t\x00]+", "", value)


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
    if existing_ssock is None:
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            cert_info["error"] = f"Invalid TLS port (expected int 1..65535): {port!r}"
            return cert_info
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or float(timeout) <= 0
        ):
            cert_info["error"] = "Invalid TLS timeout (expected positive finite seconds)."
            return cert_info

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
                    cert_info["issuer"] = _redact_sensitive(str(v))
                    break

        for item in cert.get("subject", ()):
            for k, v in item:
                if k == "commonName":
                    cert_info["subject"] = _redact_sensitive(str(v))
                    break

    try:
        if existing_ssock is not None:
            cert = existing_ssock.getpeercert()
            if cert:
                parse_cert(cert, existing_ssock.version() or "Unknown")
        else:
            clean_tls = _strip_crlf((hostname or "").strip())
            unbracketed = clean_tls[1:-1] if (clean_tls.startswith("[") and clean_tls.endswith("]")) else clean_tls
            host_low = unbracketed.rstrip(".").lower()
            if (
                not host_low
                or host_low in _BLOCKED_METADATA_HOSTS
                or host_low.endswith((".local", ".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid"))
                or _is_blocked_imds_or_unspecified(host_low)
            ):
                cert_info["error"] = f"Blocked cloud metadata, restricted, or unspecified TLS target: {_redact_sensitive(hostname)}"
                return cert_info
            lit = unbracketed.split("%", 1)[0]
            try:
                tls_target = str(ipaddress.ip_address(lit))
            except ValueError:
                tls_target = unbracketed
            infos = socket.getaddrinfo(tls_target, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for info in infos:
                cand_ip = str(info[4][0])
                if _is_blocked_imds_or_unspecified(cand_ip):
                    cert_info["error"] = f"Resolved IP '{_redact_sensitive(cand_ip)}' blocked by cloud metadata/unspecified guard."
                    return cert_info
            with socket.create_connection((tls_target, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=tls_target) as ssock:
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
    xfo_val = present_map.get("x-frame-options", "").strip().lower()
    xcto_val = present_map.get("x-content-type-options", "").strip().lower()
    acao_val = present_map.get("access-control-allow-origin", "").strip().lower()
    cors_wildcard_credentials = (
        acao_val == "*"
        and present_map.get("access-control-allow-credentials", "").strip().lower() == "true"
    )
    return {
        "present": present,
        "missing": missing,
        "score": round((len(present) / len(_CORE_SEC_HEADERS)) * 100),
        "server": present_map.get("server", ""),
        "cors_wildcard_credentials": cors_wildcard_credentials,
        "cors_null_origin": acao_val == "null",
        "xfo_weak": bool(xfo_val and xfo_val not in ("deny", "sameorigin")),
        "xcto_weak": bool(xcto_val and xcto_val != "nosniff"),
        "csp_unsafe": ("'unsafe-inline'" in csp_val or "'unsafe-eval'" in csp_val) if csp_val else False,
        "referrer_unsafe": ref_val == "unsafe-url",
    }


def profile_http_endpoint(url: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Profile latency milestones, SSL status, and security headers for an HTTP/HTTPS endpoint."""
    if not isinstance(url, str):
        return {
            "url": _redact_sensitive(url),
            "hostname": "",
            "status_code": 0,
            "dns_ms": 0.0,
            "tcp_ms": 0.0,
            "tls_ms": 0.0,
            "ttfb_ms": 0.0,
            "total_ms": 0.0,
            "ssl": None,
            "security_headers": None,
            "error": "URL must be a non-empty string.",
        }
    orig_url = url
    raw_url = orig_url.strip()
    low_orig = orig_url.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in orig_url) or any(
        tok in low_orig for tok in ("%0d", "%0a", "%00", "%09")
    ):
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
            "error": "URL contains forbidden CR/LF/NUL/TAB control characters.",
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

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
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
            "error": "timeout must be a positive finite number.",
        }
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
    if any(ch.isspace() for ch in host_low):
        metrics["error"] = "Invalid URL: hostname contains internal whitespace"
        return metrics
    if host_low in _BLOCKED_METADATA_HOSTS or host_low.endswith((".local", ".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid")) or _is_blocked_imds_or_unspecified(host_low):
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
        for info in addr_infos:
            cand_ip = str(info[4][0])
            if _is_blocked_imds_or_unspecified(cand_ip):
                metrics["error"] = f"Resolved IP '{_redact_sensitive(cand_ip)}' blocked by cloud metadata/unspecified guard."
                return metrics
        family, socktype, proto, _canon, sockaddr = addr_infos[0]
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
        import stat as _stat
        out_p = Path(args.out)

        def _is_rep(p: Path) -> bool:
            raw = str(p)
            if not raw.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
                return True
            try:
                abs_p = Path(os.path.abspath(raw))
            except (OSError, ValueError):
                return True
            for cur in (abs_p, *abs_p.parents):
                if cur.parent == cur:
                    continue
                try:
                    if os.path.islink(str(cur)):
                        return True
                    st = os.lstat(str(cur))
                except FileNotFoundError:
                    continue
                except OSError:
                    return True
                if _stat.S_ISLNK(getattr(st, "st_mode", 0)):
                    return True
                attrs = getattr(st, "st_file_attributes", 0)
                if bool(attrs & 0x400) and getattr(st, "st_reparse_tag", 0) in (0, 0xA0000003, 0xA000000C):
                    return True
            return False

        if _is_rep(out_p):
            print(f"[!] Refusing symlink/reparse output path: {_redact_sensitive(args.out)}", file=sys.stderr)
            sys.exit(2)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        if _is_rep(out_p):
            print(f"[!] Refusing symlink/reparse output path: {_redact_sensitive(args.out)}", file=sys.stderr)
            sys.exit(2)
        fd, tmp_p = tempfile.mkstemp(dir=str(out_p.parent), prefix=".http_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            if _is_rep(out_p):
                raise ValueError(f"Refusing symlink/reparse output path: {_redact_sensitive(args.out)}")
            os.replace(tmp_p, out_p)
        except Exception:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
            raise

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
