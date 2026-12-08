#!/usr/bin/env python3
"""
High-Speed Web Lead & Contact Extractor
=======================================
Crawls target websites and landing pages to harvest business contact intelligence:
- Extracts HTML-unescaped, mailto:, and inline emails (filtered against media & noreply noise)
- Classifies personal vs role addresses, captures phones and social links
- Enforces [REDACTED-IP] / credential redaction and Excel CSV formula neutralization
- Multi-threaded crawling with JSON and CSV export

Keywords: lead generation, web scraper, email harvester, contact extraction, osint
"""

from __future__ import annotations

import argparse
import csv
import html as html_lib
import ipaddress
import json
import logging
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import unquote, urljoin, urlparse

logger = logging.getLogger(__name__)

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    requests = None
    BeautifulSoup = None

EMAIL_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b")
PHONE_REGEX = re.compile(r"(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}")

SOCIAL_DOMAINS = {
    "linkedin": re.compile(r"https?://(?:www\.)?linkedin\.com/(?:company|in)/[A-Za-z0-9_-]+"),
    "twitter": re.compile(r"https?://(?:www\.)?(?:twitter\.com|x\.com)/[A-Za-z0-9_]+"),
    "github": re.compile(r"https?://(?:www\.)?github\.com/[A-Za-z0-9_-]+"),
    "facebook": re.compile(r"https?://(?:www\.)?facebook\.com/[A-Za-z0-9_.-]+"),
    "instagram": re.compile(r"https?://(?:www\.)?instagram\.com/[A-Za-z0-9_.-]+"),
}

IGNORE_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js",
    ".woff", ".woff2", ".avif", ".ico", ".map", ".ttf", ".eot", ".pdf", ".zip",
)
_ARABIC_DIGIT_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
ROLE_PREFIXES = {"info", "sales", "support", "admin", "contact", "billing", "hello", "office", "hr", "jobs"}
NOREPLY_PREFIXES = ("noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon", "bounce")

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
_BLOCKED_IMDS_V4 = ipaddress.ip_network("169.254.0.0/16")
_ALIBABA_IMDS_IP = ipaddress.ip_address("100.100.100.200")
_EC2_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")
_BLOCKED_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data", "metadata"}
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_URL_CRED_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")


def _parse_ip_literal(raw_host: str) -> Any:
    clean = (raw_host or "").strip().strip("[]").rstrip(".").split("%", 1)[0]
    if not clean or any(ch.isspace() for ch in clean):
        return None
    addr = None
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(clean))
        except OSError:
            return None
    mapped = getattr(addr, "ipv4_mapped", None)
    return mapped if mapped is not None else addr


def _is_blocked_scrape_url(url: str, *, allow_internal: bool = False) -> Optional[str]:
    """Validate HTTP(S) URLs against CRLF, cloud metadata, non-canonical IPv4 IMDS, multicast, and internal SSRF targets."""
    low = (url or "").lower()
    if any(ch in (url or "") for ch in ("\r", "\n", "\x00")) or "%0d" in low or "%0a" in low or "%00" in low:
        return "Blocked URL containing forbidden control characters."
    try:
        parsed = urlparse((url or "").strip())
    except ValueError:
        return "Malformed target URL."
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return f"Blocked unsupported URL scheme '{scheme or 'empty'}' (SSRF protection)."
    try:
        port = parsed.port
    except ValueError:
        return "Blocked URL with invalid TCP port."
    if port is not None and not (1 <= port <= 65535):
        return "Blocked URL with out-of-range TCP port."
    host = (parsed.hostname or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return "URL must contain a valid hostname."
    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".internal"):
        return "Blocked cloud metadata target under SSRF protection."
    addr = _parse_ip_literal(host)
    if addr is not None:
        if addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            return "Blocked link-local IMDS, multicast, or unspecified IP under SSRF protection."
        if isinstance(addr, ipaddress.IPv4Address) and (addr in _BLOCKED_IMDS_V4 or addr == _ALIBABA_IMDS_IP):
            return "Blocked cloud metadata IP under SSRF protection."
        if addr == _EC2_IPV6_IMDS:
            return "Blocked EC2 IPv6 metadata target under SSRF protection."
        if not allow_internal:
            nets = _LOCAL_IPV4_NETS if addr.version == 4 else _LOCAL_IPV6_NETS
            if any(addr in n for n in nets):
                return "Blocked loopback/private IP address under SSRF protection."
        return None
    if not allow_internal and (
        host == "localhost"
        or host.endswith((".local", ".localhost", ".localdomain", ".onion", ".home.arpa", ".lan", ".arpa"))
    ):
        return "Blocked internal/local hostname under SSRF protection."
    try:
        infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError:
        infos = []
    for info in infos:
        resolved = _parse_ip_literal(str(info[4][0]))
        if resolved is None:
            continue
        if resolved.is_unspecified or resolved.is_link_local or resolved.is_multicast or resolved == _ALIBABA_IMDS_IP or resolved == _EC2_IPV6_IMDS:
            return "Blocked host resolving to cloud metadata or unspecified IP (SSRF protection)."
        if not allow_internal:
            nets = _LOCAL_IPV4_NETS if resolved.version == 4 else _LOCAL_IPV6_NETS
            if any(resolved in n for n in nets):
                return "Blocked host resolving to loopback/private IP (SSRF protection)."
    return None


def _sanitize_text(text: str) -> str:
    """Scrub embedded URL credentials and public IPv4 literals."""
    if not text:
        return text
    cleaned = _URL_CRED_RE.sub(r"\1[REDACTED-SECRET]@", text)

    def _sub(match: re.Match[str]) -> str:
        tok = match.group(1)
        try:
            addr = ipaddress.IPv4Address(tok)
        except ValueError:
            return tok
        return tok if any(addr in net for net in _LOCAL_IPV4_NETS) else "[REDACTED-IP]"

    return _IPV4_RE.sub(_sub, cleaned)


def _csv_safe(val: object) -> str:
    s = "" if val is None else str(val).replace("\r\n", "\n").replace("\r", "\n")
    stripped = s.lstrip(" \t\r\n\x0b\x0c")
    if s and (s[0] in ("=", "+", "-", "@", "\t", "\r", "\x0b", "\x0c") or (stripped and stripped[0] in ("=", "+", "-", "@"))):
        return f"'{s}"
    return s


def clean_emails(raw_emails: List[str]) -> Set[str]:
    """Filter out media extensions, package-version false positives, dummy domains, and noreply traps cleanly."""
    cleaned: Set[str] = set()
    for e in raw_emails:
        e_lower = e.lower().strip(".")
        if not e_lower or len(e_lower) >= 100 or "@" not in e_lower or any(e_lower.endswith(ext) for ext in IGNORE_EXTENSIONS):
            continue
        domain_part = e_lower.split("@", 1)[1]
        tld = domain_part.rsplit(".", 1)[-1] if "." in domain_part else ""
        if len(tld) < 2 or not (tld.isalpha() or tld.startswith("xn--")):
            continue
        if any(dummy in e_lower for dummy in ("example.com", "w3.org", "schema.org", "test.com")):
            continue
        local_part = e_lower.split("@", 1)[0]
        if local_part.startswith(NOREPLY_PREFIXES):
            continue
        cleaned.add(e_lower)
    return cleaned


def extract_contacts_from_html(html: str, base_url: str = "") -> Dict[str, Any]:
    """Parse HTML for unescaped/mailto emails, role classification, phones, and social links."""
    soup = BeautifulSoup(html, "html.parser") if BeautifulSoup else None
    title = soup.title.string.strip() if soup and soup.title and soup.title.string else ""

    decoded_html = html_lib.unescape(html)
    candidates = list(EMAIL_REGEX.findall(decoded_html))
    if soup:
        for a in soup.find_all("a", href=True):
            href = html_lib.unescape(str(a["href"]).strip())
            if href.lower().startswith("mailto:"):
                addr = unquote(href[7:].split("?", 1)[0]).strip()
                candidates.extend(EMAIL_REGEX.findall(addr))

    all_emails = sorted(clean_emails(candidates))
    role_emails = [e for e in all_emails if e.split("@", 1)[0] in ROLE_PREFIXES]
    personal_emails = [e for e in all_emails if e not in role_emails]

    valid_phones: Set[str] = set()
    phone_source = decoded_html.translate(_ARABIC_DIGIT_TRANS)
    for p in PHONE_REGEX.findall(phone_source):
        p_strip = p.strip()
        digits = re.sub(r"\D", "", p_strip)
        if 10 <= len(digits) <= 15:
            valid_phones.add(p_strip)

    socials_map: Dict[str, List[str]] = {}
    for platform_name, pattern in SOCIAL_DOMAINS.items():
        matches = pattern.findall(decoded_html)
        if matches:
            socials_map[platform_name] = sorted(set(matches))

    internal_links: List[str] = []
    if soup and base_url:
        base_netloc = urlparse(base_url).netloc
        links: Set[str] = set()
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            full_url = urljoin(base_url, href)
            if urlparse(full_url).netloc == base_netloc and not full_url.endswith(IGNORE_EXTENSIONS):
                links.add(full_url.split("#")[0])
        internal_links = list(links)[:25]

    return {
        "title": title,
        "emails": all_emails,
        "personal_emails": personal_emails,
        "role_emails": role_emails,
        "phones": sorted(valid_phones),
        "socials": socials_map,
        "internal_links": internal_links,
    }


def scrape_page_leads(url: str, timeout: float = 8.0, *, allow_internal: bool = False, max_redirects: int = 3) -> Dict[str, Any]:
    """Scrape contact info and social links from a single URL with hop-by-hop SSRF redirect validation."""
    if not requests or not BeautifulSoup:
        raise ImportError("requests and beautifulsoup4 are required for web scraping.")

    raw_url = (url or "").strip()
    if "://" not in raw_url and not raw_url.lower().startswith(("http:", "https:", "file:", "javascript:")):
        raw_url = "https://" + raw_url

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    result: Dict[str, Any] = {
        "url": _sanitize_text(raw_url),
        "title": "",
        "status": 0,
        "emails": [],
        "personal_emails": [],
        "role_emails": [],
        "phones": [],
        "socials": {},
        "internal_links": [],
    }

    block_reason = _is_blocked_scrape_url(raw_url, allow_internal=allow_internal)
    if block_reason:
        result["error"] = block_reason
        return result

    current_url = raw_url
    try:
        resp = None
        for _hop in range(max(0, int(max_redirects)) + 1):
            resp = requests.get(current_url, headers=headers, timeout=timeout, verify=True, allow_redirects=False)
            if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                next_url = urljoin(current_url, str(resp.headers["Location"]).strip())
                hop_err = _is_blocked_scrape_url(next_url, allow_internal=allow_internal)
                if hop_err:
                    result["error"] = f"Redirect {hop_err}"
                    return result
                current_url = next_url
                continue
            break
        else:
            result["error"] = "Exceeded maximum redirect hops (SSRF/loop protection)."
            return result

        if resp is None:
            return result
        result["status"] = resp.status_code
        if resp.status_code != 200:
            return result
        extracted = extract_contacts_from_html(resp.text, base_url=current_url)
        result.update(extracted)
    except Exception as e:
        result["error"] = _sanitize_text(str(e))
        logger.debug("Lead scrape error for %s: %s", result["url"], result["error"])

    return result


def run_crawler(start_urls: List[str], max_depth: int = 1, threads: int = 5) -> List[Dict[str, Any]]:
    """Crawl initial URLs and extract contact intelligence."""
    visited: Set[str] = set()
    to_visit: Set[str] = set(start_urls)
    results: List[Dict[str, Any]] = []

    for depth in range(max_depth):
        if not to_visit:
            break
        current_batch = list(to_visit)
        to_visit = set()

        with ThreadPoolExecutor(max_workers=max(1, threads)) as executor:
            future_to_url = {executor.submit(scrape_page_leads, u): u for u in current_batch if u not in visited}
            for future in as_completed(future_to_url):
                u = future_to_url[future]
                visited.add(u)
                try:
                    res = future.result()
                    results.append(res)
                    if depth + 1 < max_depth:
                        for internal_link in res.get("internal_links", []):
                            if internal_link not in visited:
                                to_visit.add(internal_link)
                except Exception as exc:
                    results.append({"url": _sanitize_text(u), "status": 0, "error": _sanitize_text(str(exc)), "emails": []})

    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="High-Speed Web Lead & Contact Extractor"
    )
    parser.add_argument("urls", nargs="+", help="One or more seed URLs to extract leads from")
    parser.add_argument("--depth", "-d", type=int, default=1, help="Crawl depth")
    parser.add_argument("--threads", "-t", type=int, default=5, help="Crawler thread concurrency")
    parser.add_argument("--output", "-o", default=None, help="Export results to CSV or JSON file")
    parser.add_argument("--json", action="store_true", help="Print output formatted as JSON")

    args = parser.parse_args()

    print(f"[*] Crawling {len(args.urls)} target(s) at depth {args.depth}...")
    records = run_crawler(args.urls, max_depth=args.depth, threads=args.threads)

    if args.json:
        print(json.dumps(records, indent=2, ensure_ascii=False))
        return

    print("\n" + "=" * 70)
    print(f"Discovered Lead Intelligence ({len(records)} page(s) analyzed):")
    print("=" * 70)

    for item in records:
        print(f"\n[URL]   : {item['url']}")
        if item.get("error"):
            print(f"[Status]: [ERROR] {item['error']}")
        elif item.get("status") and item.get("status") != 200:
            print(f"[Status]: HTTP {item['status']}")
        print(f"[Title] : {item.get('title', 'N/A')}")
        emails_str = ", ".join(item.get("emails", [])) or "None"
        phones_str = ", ".join(item.get("phones", [])) or "None"
        print(f"[Emails]: {emails_str}")
        print(f"[Phones]: {phones_str}")
        socials = item.get("socials", {})
        if socials:
            print("[Social Profiles]:")
            for plat, links in socials.items():
                print(f"  - {plat.capitalize()}: {', '.join(links)}")

    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        if out_p.suffix.lower() == ".json":
            with open(out_p, "w", encoding="utf-8") as f:
                json.dump(records, f, indent=2, ensure_ascii=False)
            print(f"\n[+] Saved results to {args.output}")
        else:
            with open(out_p, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow(["URL", "Title", "Emails", "Phones", "Socials"])
                for it in records:
                    soc_flat = " | ".join([f"{k}: {', '.join(v)}" for k, v in it.get("socials", {}).items()])
                    writer.writerow([
                        _csv_safe(it["url"]),
                        _csv_safe(it.get("title", "")),
                        _csv_safe("; ".join(it.get("emails", []))),
                        _csv_safe("; ".join(it.get("phones", []))),
                        _csv_safe(soc_flat),
                    ])
            print(f"\n[+] Saved CSV export to {args.output}")


if __name__ == "__main__":
    main()
