#!/usr/bin/env python3
"""
On-Page SEO, OpenGraph, Structured Data & Hygiene Auditor
=========================================================
Audits web URLs or local HTML files for SEO, accessibility, and defensive hygiene:
- Title tag & Meta description length audit (Unicode/Arabic-safe)
- Canonical URL, Robots, `<html lang>`, and responsive `viewport` checks
- OpenGraph, Twitter Card & JSON-LD structured data parsing
- Missing image `alt` & reverse-tabnabbing (`target="_blank"` without `rel="noopener"`) checks
- Clean `--file`, `--out`, and `--json` offline automation modes

Keywords: seo auditor, on-page seo, opengraph checker, web crawler, digital marketing
"""

import argparse
import ipaddress
import json
import re
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:
    requests = None

try:
    from bs4 import BeautifulSoup
except ImportError:
    BeautifulSoup = None

_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\]")
_BARE_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15})(?![A-Za-z0-9:.])")
_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@")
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
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\r\n\s\"']+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n]+)",
    re.IGNORECASE,
)
_CLOUD_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data"}


def _is_local_ip(addr: Any) -> bool:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return any(addr.ipv4_mapped in net for net in _PRIVATE_NETS if net.version == 4)
        return any(addr in net for net in _PRIVATE_NETS if net.version == 6)
    return any(addr in net for net in _PRIVATE_NETS if net.version == 4)


def _is_internal_url(url: str) -> bool:
    """Reject CR/LF/NUL, non-HTTP(S), loopback, RFC1918 LAN, metadata hosts, and DNS rebinding to local IPs."""
    low = (url or "").lower()
    if any(ch in (url or "") for ch in ("\r", "\n", "\x00")) or "%0d" in low or "%0a" in low or "%00" in low:
        return True
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return True
    if parsed.scheme.lower() not in ("http", "https"):
        return True
    host = (parsed.hostname or "").strip(".").lower()
    if not host or host == "localhost" or host in _CLOUD_METADATA_HOSTS or host.endswith((".local", ".internal", ".localhost", ".localdomain", ".onion", ".home.arpa", ".lan", ".arpa")):
        return True
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
        if str(addr) in ("0.0.0.0", "::"):
            return True
        return _is_local_ip(addr)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
        except OSError:
            return False
        for info in infos:
            resolved_ip = info[4][0]
            try:
                if _is_local_ip(ipaddress.ip_address(resolved_ip.split("%", 1)[0])):
                    return True
            except ValueError:
                continue
        return False


def _extract_jsonld_claims(node: Any, types_out: List[str], names_out: List[str]) -> None:
    if isinstance(node, list):
        for item in node:
            _extract_jsonld_claims(item, types_out, names_out)
        return
    if not isinstance(node, dict):
        return
    raw_type = node.get("@type")
    if isinstance(raw_type, list):
        for t in raw_type:
            if t and str(t) not in types_out:
                types_out.append(str(t))
    elif raw_type and str(raw_type) not in types_out:
        types_out.append(str(raw_type))
    raw_name = node.get("name")
    if isinstance(raw_name, str) and raw_name.strip() and raw_name.strip() not in names_out:
        names_out.append(raw_name.strip())
    if "@graph" in node:
        _extract_jsonld_claims(node["@graph"], types_out, names_out)


def _extract_jsonld_types(node: Any, out: List[str]) -> None:
    _extract_jsonld_claims(node, out, [])


def _redact_sensitive(text: str) -> str:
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
        return match.group(0) if (addr.is_unspecified or _is_local_ip(addr)) else "[REDACTED-IP]"

    def _sub(match: re.Match[str]) -> str:
        tok = match.group(0)
        try:
            addr = ipaddress.IPv4Address(tok)
        except ValueError:
            return tok
        return tok if (addr.is_unspecified or _is_local_ip(addr)) else "[REDACTED-IP]"

    cleaned = _BRACKETED_IPV6_RE.sub(_sub_v6, cleaned)
    cleaned = _BARE_IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub, cleaned)


def audit_html_seo(html: str, source_label: str = "local.html", status_code: int = 200) -> Dict[str, Any]:
    """Perform offline on-page SEO, accessibility, and defensive hygiene audit on HTML markup."""
    if not BeautifulSoup:
        raise ImportError("beautifulsoup4 is required for SEO auditor.")

    report: Dict[str, Any] = {
        "url": _redact_sensitive(source_label),
        "status_code": status_code,
        "lang": None,
        "has_viewport": False,
        "title": None,
        "title_length": 0,
        "description": None,
        "description_length": 0,
        "canonical": None,
        "robots": None,
        "headings": {"h1": [], "h2_count": 0, "h3_count": 0, "skipped_levels": []},
        "opengraph": {},
        "twitter": {},
        "json_ld_types": [],
        "json_ld_unmirrored": [],
        "images": {"total": 0, "missing_alt": 0},
        "unsafe_blank_links": 0,
        "score": 100,
        "warnings": [],
    }

    soup = BeautifulSoup(html or "", "html.parser")

    # Document language & viewport
    html_el = soup.find("html")
    if html_el and html_el.get("lang"):
        report["lang"] = str(html_el["lang"]).strip()
    else:
        report["warnings"].append("Missing <html lang='...'> attribute.")
        report["score"] -= 5

    vp_el = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "viewport"})
    if vp_el and vp_el.get("content"):
        report["has_viewport"] = True
    else:
        report["warnings"].append("Missing responsive <meta name='viewport'> tag.")
        report["score"] -= 5

    # 1. Title Audit
    title_el = soup.find("title")
    title_raw = title_el.get_text(strip=True) if title_el else ""
    if title_raw:
        report["title"] = title_raw
        report["title_length"] = len(title_raw)
        if len(title_raw) < 30:
            report["warnings"].append("Title is too short (< 30 chars). Consider expanding.")
            report["score"] -= 10
        elif len(title_raw) > 65:
            report["warnings"].append("Title is too long (> 65 chars). May be truncated in SERPs.")
            report["score"] -= 5
    else:
        report["warnings"].append("Missing <title> tag!")
        report["score"] -= 25

    # 2. Meta Description Audit
    desc_el = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "description"})
    if desc_el and desc_el.get("content"):
        desc_text = str(desc_el["content"]).strip()
        report["description"] = desc_text
        report["description_length"] = len(desc_text)
        if len(desc_text) < 70:
            report["warnings"].append("Meta description is too short (< 70 chars).")
            report["score"] -= 10
        elif len(desc_text) > 160:
            report["warnings"].append("Meta description exceeds 160 chars. May get truncated.")
            report["score"] -= 5
    else:
        report["warnings"].append("Missing meta description!")
        report["score"] -= 20

    # 3. Canonical Tag (enforce single canonical element cleanly)
    canon_els = [
        el for el in soup.find_all("link")
        if "canonical" in [str(r).lower() for r in (el.get("rel") or [])]
    ]
    if canon_els and canon_els[0].get("href"):
        report["canonical"] = _redact_sensitive(str(canon_els[0]["href"]).strip())
        if len(canon_els) > 1:
            report["warnings"].append(f"Multiple rel='canonical' tags detected ({len(canon_els)}); keep exactly one.")
            report["score"] -= 5
    else:
        report["warnings"].append("Missing rel='canonical' tag.")
        report["score"] -= 5

    # 4. Robots Directives
    robots_el = soup.find("meta", attrs={"name": lambda x: x and x.lower() == "robots"})
    if robots_el and robots_el.get("content"):
        report["robots"] = str(robots_el["content"]).strip()
        if "noindex" in report["robots"].lower():
            report["warnings"].append("Page has 'noindex' meta tag - will not be indexed by search engines!")
            report["score"] -= 20

    # 5. Heading Structure
    h1_tags = [h.get_text(strip=True) for h in soup.find_all("h1")]
    report["headings"]["h1"] = h1_tags
    report["headings"]["h2_count"] = len(soup.find_all("h2"))
    report["headings"]["h3_count"] = len(soup.find_all("h3"))

    if len(h1_tags) == 0:
        report["warnings"].append("Missing <h1> main heading tag.")
        report["score"] -= 15
    elif len(h1_tags) > 1:
        report["warnings"].append(f"Multiple <h1> tags found ({len(h1_tags)}). Recommended: exactly 1.")
        report["score"] -= 5

    prev_level = 0
    skipped_levels: List[str] = []
    for h_el in soup.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
        lvl = int(h_el.name[1])
        if prev_level and lvl > prev_level + 1:
            skipped_levels.append(f"h{prev_level}->h{lvl}")
        prev_level = lvl
    report["headings"]["skipped_levels"] = skipped_levels
    if skipped_levels:
        report["warnings"].append(f"Heading level jump(s) detected: {', '.join(skipped_levels)}.")
        report["score"] -= 5

    # 6. OpenGraph, Twitter Cards & JSON-LD
    for tag in soup.find_all("meta"):
        prop = str(tag.get("property") or "").lower()
        name = str(tag.get("name") or "").lower()
        content = str(tag.get("content") or "")
        if prop.startswith("og:"):
            report["opengraph"][prop] = _redact_sensitive(content)
        elif name.startswith("twitter:"):
            report["twitter"][name] = _redact_sensitive(content)

    jsonld_names: List[str] = []
    for ld_script in soup.find_all("script", attrs={"type": lambda t: t and "ld+json" in t.lower()}):
        raw_ld = (ld_script.string or ld_script.get_text() or "").strip()
        if not raw_ld:
            continue
        try:
            parsed_ld = json.loads(raw_ld)
            _extract_jsonld_claims(parsed_ld, report["json_ld_types"], jsonld_names)
        except ValueError:
            report["warnings"].append("Invalid JSON-LD structured data block.")
    visible_body_text = soup.body.get_text(" ", strip=True).lower() if soup.body else ""
    if jsonld_names and visible_body_text:
        report["json_ld_unmirrored"] = [
            nm for nm in jsonld_names if nm.lower() not in visible_body_text
        ]

    if not report["opengraph"].get("og:image"):
        report["warnings"].append("Missing og:image social share thumbnail.")
        report["score"] -= 5
    if not report["opengraph"].get("og:title"):
        report["warnings"].append("Missing og:title social metadata.")
        report["score"] -= 5

    # 7. Images without Alt Attributes & Unsafe target="_blank" Links
    imgs = soup.find_all("img")
    report["images"]["total"] = len(imgs)
    missing_alt = sum(1 for img in imgs if not img.get("alt") or not str(img["alt"]).strip())
    report["images"]["missing_alt"] = missing_alt
    if missing_alt > 0:
        report["warnings"].append(f"{missing_alt} image(s) missing 'alt' accessibility description.")
        report["score"] -= min(10, missing_alt * 2)

    unsafe_blank = 0
    for a in soup.find_all("a"):
        target = str(a.get("target") or "").lower().strip()
        if target == "_blank":
            rels = {r.lower() for r in (a.get("rel") or [])}
            if "noopener" not in rels:
                unsafe_blank += 1
    report["unsafe_blank_links"] = unsafe_blank
    if unsafe_blank > 0:
        report["warnings"].append(f"{unsafe_blank} target='_blank' link(s) missing rel='noopener' (tabnabbing risk).")
        report["score"] -= min(10, unsafe_blank * 2)

    report["score"] = max(0, min(100, report["score"]))
    return report


def audit_url_seo(url: str, timeout: float = 8.0, max_redirects: int = 3) -> Dict[str, Any]:
    """Fetch a live HTTP/HTTPS URL safely (hop-by-hop SSRF validation) and audit SEO & hygiene."""
    if not requests or not BeautifulSoup:
        raise ImportError("requests and beautifulsoup4 are required for SEO auditor.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if _is_internal_url(url):
        res = audit_html_seo("", source_label=url, status_code=0)
        res["warnings"] = ["Blocked internal/private URL target (SSRF protection)."]
        res["score"] = 0
        return res

    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    }

    current_url = url
    try:
        resp = None
        for _hop in range(max(0, max_redirects) + 1):
            resp = requests.get(current_url, headers=headers, timeout=timeout, verify=True, allow_redirects=False)
            if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                next_url = urljoin(current_url, str(resp.headers["Location"]).strip())
                if _is_internal_url(next_url):
                    res = audit_html_seo("", source_label=current_url, status_code=0)
                    res["warnings"] = ["Blocked redirect toward internal/private URL target (SSRF protection)."]
                    res["score"] = 0
                    return res
                current_url = next_url
                continue
            break
        else:
            res = audit_html_seo("", source_label=current_url, status_code=0)
            res["warnings"] = ["Exceeded maximum redirect hops (SSRF/loop protection)."]
            res["score"] = 0
            return res

        if resp is None or resp.status_code != 200:
            code = resp.status_code if resp is not None else 0
            res = audit_html_seo("", source_label=current_url, status_code=code)
            res["warnings"] = [f"HTTP status is {code} instead of 200 OK"]
            res["score"] = 70
            return res
        return audit_html_seo(resp.text, source_label=current_url, status_code=resp.status_code)
    except Exception as e:
        res = audit_html_seo("", source_label=url, status_code=0)
        res["warnings"] = [_redact_sensitive(f"Audit failure: {e}")]
        res["score"] = 0
        return res


def main():
    parser = argparse.ArgumentParser(
        description="On-Page SEO, OpenGraph, Structured Data & Hygiene Auditor"
    )
    parser.add_argument("target", help="Target website URL or path when --file is set")
    parser.add_argument("--file", action="store_true", help="Audit a local HTML file offline")
    parser.add_argument("--out", type=str, default=None, help="Write JSON output to path")
    parser.add_argument("--json", action="store_true", help="Output clean JSON")

    args = parser.parse_args()

    if not args.json:
        print(f"[*] Auditing SEO & HTML hygiene for: {_redact_sensitive(args.target)}...")

    if args.file:
        html_text = Path(args.target).read_text(encoding="utf-8", errors="replace")
        res = audit_html_seo(html_text, source_label=args.target)
    else:
        res = audit_url_seo(args.target)

    if args.out:
        Path(args.out).write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return

    print("\n" + "=" * 65)
    print(f"  SEO & Hygiene Score: {res['score']}/100")
    print("=" * 65)
    print(f"  Lang / Viewport    : lang={res['lang'] or '[MISSING]'} | viewport={res['has_viewport']}")
    print(f"  Title ({res['title_length']} chars)   : {res['title'] or '[MISSING]'}")
    print(f"  Description ({res['description_length']} chars): {res['description'] or '[MISSING]'}")
    print(f"  Canonical URL      : {res['canonical'] or '[NOT SET]'}")
    print(f"  Robots Meta        : {res['robots'] or '[DEFAULT]'}")
    print(f"  H1 Tag             : {res['headings']['h1'][0] if res['headings']['h1'] else '[NONE]'}")
    print(f"  Headings Count     : H1={len(res['headings']['h1'])}, H2={res['headings']['h2_count']}, H3={res['headings']['h3_count']}")
    print(f"  Images / BlankLink : missing_alt={res['images']['missing_alt']}/{res['images']['total']}, unsafe_blank={res['unsafe_blank_links']}")
    print(f"  OpenGraph / JSONLD : og={len(res['opengraph'])}, json_ld={res['json_ld_types']}")

    if res["warnings"]:
        print("\n=== Identified SEO & Hygiene Warnings ===")
        for w in res["warnings"]:
            print(f"  [!] {w}")
    else:
        print("\n  [+] Perfect! Zero warnings detected.")


if __name__ == "__main__":
    main()
