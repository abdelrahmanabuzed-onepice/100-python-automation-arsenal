#!/usr/bin/env python3
"""
Subdomain & DNS Reconnaissance Enumerator
=========================================
Discover active subdomains with wildcard DNS filtering, map DNS attack surface
(A, AAAA, MX, TXT, NS, CAA), and enforce [REDACTED-IP] privacy masking.

Keywords: subdomain enumeration, DNS recon, OSINT, cybersecurity, domain reconnaissance
"""

import argparse
import ipaddress
import json
import re
import socket
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Set

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

DEFAULT_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "api", "dev", "staging", "test", "portal",
    "admin", "app", "auth", "m", "support", "billing", "shop", "git",
    "cpanel", "whm", "cloud", "direct", "beta", "status", "docs", "login",
    "dashboard", "cdn", "mx", "gateway", "office", "internal", "relay",
]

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
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:.])")
_THREAD_LOCAL = threading.local()


def _is_private_ip(token: str) -> bool:
    try:
        addr = ipaddress.ip_address(token.strip("[]").split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if str(addr) in ("0.0.0.0", "::"):
        return True
    return any(addr in net for net in _PRIVATE_NETS if net.version == addr.version)


def redact_public_ips(text: str) -> str:
    """Replace non-private IPv4/IPv6 tokens in *text* with [REDACTED-IP]."""
    if not text:
        return text

    def _sub_v6(match: re.Match[str]) -> str:
        tok = match.group(0)
        return tok if _is_private_ip(tok) else "[REDACTED-IP]"

    def _sub_v4(match: re.Match[str]) -> str:
        tok = match.group(0)
        return tok if _is_private_ip(tok) else "[REDACTED-IP]"

    result = _IPV6_RE.sub(_sub_v6, text)
    return _IPV4_RE.sub(_sub_v4, result)


_DANGLING_CNAME_SUFFIXES = (
    "github.io",
    "herokuapp.com",
    "azurewebsites.net",
    "s3.amazonaws.com",
    "cloudfront.net",
    "fastly.net",
    "myshopify.com",
)


def classify_takeover_cname_hint(cname_target: str, resolved_ips: List[str]) -> Optional[str]:
    """Flag CNAME targets pointing to external cloud/SaaS hosts when no A/AAAA target resolves."""
    target_norm = (cname_target or "").strip().rstrip(".").lower()
    if not target_norm or resolved_ips:
        return None
    for suffix in _DANGLING_CNAME_SUFFIXES:
        if target_norm == suffix or target_norm.endswith(f".{suffix}"):
            return f"Potential dangling CNAME to {suffix} without A record"
    return None


def normalize_domain(raw: str) -> str:
    """Normalize a domain or URL down to lowercase clean domain name safely."""
    raw_val = raw or ""
    low_val = raw_val.lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_val) or any(
        tok in low_val for tok in ("%00", "%09", "%0a", "%0d")
    ):
        raise ValueError("Domain contains forbidden control characters (CRLF/NUL/TAB)")
    cleaned = raw_val.strip().lower()
    if cleaned.startswith("http://"):
        cleaned = cleaned[7:]
    elif cleaned.startswith("https://"):
        cleaned = cleaned[8:]
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0].strip().rstrip(".")
    return cleaned


def get_configured_resolver() -> Any:
    """Create a thread-local DNS resolver with public fallback nameservers."""
    if not HAS_DNSPYTHON:
        return None
    r = getattr(_THREAD_LOCAL, "resolver", None)
    if r is None:
        r = dns.resolver.Resolver()
        r.nameservers = ["8.8.8.8", "1.1.1.1", "8.8.4.4"]
        r.timeout = 1.5
        r.lifetime = 2.0
        _THREAD_LOCAL.resolver = r
    return r


def query_root_dns_records(domain: str) -> Dict[str, List[str]]:
    """Query standard DNS records (A, AAAA, MX, TXT, NS, CAA) for the root domain."""
    records: Dict[str, List[str]] = {
        "A": [],
        "AAAA": [],
        "MX": [],
        "TXT": [],
        "NS": [],
        "CAA": [],
    }

    resolver = get_configured_resolver()
    if resolver:
        for rtype in records:
            try:
                answers = resolver.resolve(domain, rtype)
                records[rtype] = [redact_public_ips(str(r.to_text()).strip('"')) for r in answers]
            except Exception:
                pass

    if not records["A"]:
        try:
            ips = socket.gethostbyname_ex(domain)[2]
            records["A"] = [redact_public_ips(ip) for ip in ips]
        except Exception:
            pass

    return records


def resolve_subdomain(subdomain: str, root_domain: str, resolver: Any = None) -> Optional[Dict[str, Any]]:
    """Resolve a specific subdomain candidate using dnspython or socket fallback."""
    fqdn = f"{subdomain}.{root_domain}"
    active_resolver = resolver or get_configured_resolver()
    if active_resolver:
        try:
            answers = active_resolver.resolve(fqdn, "A")
            ips = [r.to_text() for r in answers]
            if ips:
                return {"subdomain": subdomain, "fqdn": fqdn, "ips": ips, "status": "ACTIVE"}
        except Exception:
            pass
    else:
        try:
            ips = socket.gethostbyname_ex(fqdn)[2]
            if ips:
                return {"subdomain": subdomain, "fqdn": fqdn, "ips": ips, "status": "ACTIVE"}
        except Exception:
            pass

    return None


def detect_wildcard_ips(root_domain: str) -> Set[str]:
    """Probe random nonce labels to detect catch-all wildcard A records (*).domain."""
    wildcard_ips: Set[str] = set()
    for _ in range(2):
        probe_label = f"_wc-{uuid.uuid4().hex[:12]}"
        res = resolve_subdomain(probe_label, root_domain)
        if res and res.get("ips"):
            wildcard_ips.update(res["ips"])
    return wildcard_ips


def run_enumeration(
    domain: str,
    wordlist: List[str],
    threads: int = 30,
    check_wildcard: bool = True,
) -> Dict[str, Any]:
    """Run concurrent subdomain discovery with wildcard filtering and [REDACTED-IP] output masking."""
    clean_domain = normalize_domain(domain)
    if not clean_domain:
        raise ValueError("Domain cannot be empty")

    if isinstance(threads, bool):
        raise ValueError("threads must be a positive integer.")
    safe_threads = max(1, min(int(threads), 64))
    dns_records = query_root_dns_records(clean_domain)
    wildcard_ips = detect_wildcard_ips(clean_domain) if check_wildcard else set()

    raw_hits: List[Dict[str, Any]] = []
    filtered_wildcard_count = 0

    candidates = [sub.strip().lower() for sub in wordlist if sub and sub.strip() and not sub.strip().startswith("#")]
    candidates = list(dict.fromkeys(candidates))

    with ThreadPoolExecutor(max_workers=min(safe_threads, max(1, len(candidates)))) as executor:
        futures = {executor.submit(resolve_subdomain, sub, clean_domain): sub for sub in candidates}
        for future in as_completed(futures):
            res = future.result()
            if not res:
                continue
            raw_ips = set(res.get("ips") or [])
            if wildcard_ips and raw_ips and raw_ips.issubset(wildcard_ips):
                filtered_wildcard_count += 1
                continue
            raw_hits.append(res)

    active_subdomains = [
        {
            "subdomain": hit["subdomain"],
            "fqdn": hit["fqdn"],
            "ips": [redact_public_ips(ip) for ip in hit["ips"]],
            "status": hit["status"],
        }
        for hit in sorted(raw_hits, key=lambda x: x["fqdn"])
    ]

    return {
        "domain": clean_domain,
        "wildcard_detected": bool(wildcard_ips),
        "wildcard_filtered_count": filtered_wildcard_count,
        "root_dns_records": dns_records,
        "scanned_candidates": len(candidates),
        "found_subdomains_count": len(active_subdomains),
        "subdomains": active_subdomains,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain & DNS Reconnaissance Enumerator"
    )
    parser.add_argument("domain", help="Target root domain (e.g. example.com)")
    parser.add_argument("--wordlist", "-w", type=str, default=None,
                        help="Path to custom subdomain wordlist file (one per line)")
    parser.add_argument("--threads", "-t", type=int, default=30,
                        help="Number of DNS resolution threads (default: 30)")
    parser.add_argument("--no-wildcard-check", action="store_true",
                        help="Disable DNS wildcard detection")
    parser.add_argument("--out", type=str, default=None,
                        help="Optional path to save JSON report")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")

    args = parser.parse_args()

    wordlist = DEFAULT_WORDLIST
    if args.wordlist:
        try:
            with open(args.wordlist, "r", encoding="utf-8") as f:
                wordlist = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception as e:
            print(f"[!] Error loading wordlist: {e}", file=sys.stderr)
            sys.exit(1)

    if not args.json:
        print(f"[*] Enumerating subdomains for '{args.domain}' ({len(wordlist)} candidates)...")
    data = run_enumeration(
        args.domain,
        wordlist,
        threads=args.threads,
        check_wildcard=not args.no_wildcard_check,
    )

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return

    if data["wildcard_detected"]:
        print(f"[!] Wildcard DNS detected — filtered {data['wildcard_filtered_count']} wildcard match(es)")

    print("\n=== Root Domain DNS Records ===")
    for rtype, vals in data["root_dns_records"].items():
        if vals:
            print(f"  [{rtype:<5}] {', '.join(vals[:4])}{'...' if len(vals) > 4 else ''}")

    print(f"\n=== Discovered Subdomains ({data['found_subdomains_count']}) ===")
    if not data["subdomains"]:
        print("  [-] No subdomains resolved from candidate list.")
    else:
        print(f"{'FQDN':<35} | {'Resolved IPs'}")
        print("-" * 65)
        for sub in data["subdomains"]:
            ips = ", ".join(sub["ips"][:3])
            print(f"{sub['fqdn']:<35} | {ips}")


if __name__ == "__main__":
    main()
