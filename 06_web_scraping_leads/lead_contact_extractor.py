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
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Set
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

IGNORE_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")
ROLE_PREFIXES = {"info", "sales", "support", "admin", "contact", "billing", "hello", "office", "hr", "jobs"}
NOREPLY_PREFIXES = ("noreply", "no-reply", "donotreply", "do-not-reply", "mailer-daemon", "bounce")

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_URL_CRED_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")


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
    s = "" if val is None else str(val)
    return f"'{s}" if (s and s[0] in ("=", "+", "-", "@", "\t", "\r")) else s


def clean_emails(raw_emails: List[str]) -> Set[str]:
    """Filter out media extensions, dummy domains, and noreply traps cleanly."""
    cleaned: Set[str] = set()
    for e in raw_emails:
        e_lower = e.lower().strip(".")
        if not e_lower or len(e_lower) >= 100 or any(e_lower.endswith(ext) for ext in IGNORE_EXTENSIONS):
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
    for p in PHONE_REGEX.findall(decoded_html):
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


def scrape_page_leads(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Scrape contact info and social links from a single URL."""
    if not requests or not BeautifulSoup:
        raise ImportError("requests and beautifulsoup4 are required for web scraping.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    result: Dict[str, Any] = {
        "url": _sanitize_text(url),
        "title": "",
        "status": 0,
        "emails": [],
        "personal_emails": [],
        "role_emails": [],
        "phones": [],
        "socials": {},
        "internal_links": [],
    }

    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        result["status"] = resp.status_code
        if resp.status_code != 200:
            return result
        extracted = extract_contacts_from_html(resp.text, base_url=url)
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
