#!/usr/bin/env python3
"""
SMTP Handshake & Deliverability Pre-Flight Inspector
===================================================
Inspects mail server health and recipient deliverability without dispatching email:
- MX record discovery and priority sorting
- Port 25/587 handshake, EHLO negotiation, STARTTLS inspection
- Pre-flight recipient verification (RCPT TO)
- Domain SPF and DMARC security policy audit

Keywords: smtp deliverability, mx checker, email verification, deliverability test, spf dmarc audit
"""

import argparse
import ipaddress
import json
import re
import smtplib
import socket
import sys
from typing import List, Dict, Tuple, Optional, Any

try:
    import dns.resolver
    HAS_DNSPY = True
except ImportError:
    HAS_DNSPY = False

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
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15}(?![0-9A-Fa-f:.])")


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
    """Replace public IPv4/IPv6 addresses with [REDACTED-IP] using an explicit private allowlist."""
    if not text:
        return text

    def _sub_v6(match: re.Match[str]) -> str:
        tok = match.group(0)
        return tok if _is_private_ip(tok) else "[REDACTED-IP]"

    def _sub_v4(match: re.Match[str]) -> str:
        tok = match.group(0)
        return tok if _is_private_ip(tok) else "[REDACTED-IP]"

    cleaned = _IPV6_RE.sub(_sub_v6, text)
    return _IPV4_RE.sub(_sub_v4, cleaned)


def get_mx_hosts(domain: str) -> List[Tuple[int, str]]:
    """Retrieve and rank MX records for domain."""
    mx_records = []
    if HAS_DNSPY:
        try:
            r = dns.resolver.Resolver()
            r.nameservers = ['8.8.8.8', '1.1.1.1']
            r.timeout = 3.0
            r.lifetime = 3.0
            answers = r.resolve(domain, 'MX')
            for rdata in answers:
                mx_records.append((rdata.preference, str(rdata.exchange).rstrip('.')))
            mx_records.sort(key=lambda x: x[0])
        except Exception:
            pass
    if not mx_records:
        # Fallback to domain itself as mailhost
        mx_records.append((10, domain))
    return mx_records


def query_txt_record(name: str) -> List[str]:
    """Query TXT records using public DNS."""
    if not HAS_DNSPY:
        return []
    try:
        r = dns.resolver.Resolver()
        r.nameservers = ['8.8.8.8', '1.1.1.1']
        answers = r.resolve(name, 'TXT')
        return [str(txt.to_text()).strip('"') for txt in answers]
    except Exception:
        return []


def _classify_spf(record: Optional[str]) -> Tuple[Optional[str], str]:
    if not record:
        return None, "missing"
    for tok in reversed(record.lower().split()):
        if tok in ("-all", "~all", "?all", "+all", "all"):
            mech = "+all" if tok == "all" else tok
            status = {
                "-all": "strong",
                "~all": "moderate",
                "?all": "weak",
                "+all": "critical",
            }[mech]
            return mech, status
    return None, "moderate"


def _classify_dmarc(record: Optional[str]) -> Tuple[Optional[str], str]:
    if not record:
        return None, "missing"
    m = re.search(r"(?:^|;)\s*p\s*=\s*([a-zA-Z]+)", record, re.IGNORECASE)
    if not m:
        return None, "invalid"
    pol = m.group(1).lower()
    if pol == "reject":
        return pol, "strong"
    if pol == "quarantine":
        return pol, "moderate"
    if pol == "none":
        return pol, "weak"
    return pol, "invalid"


def _count_spf_lookups(record: Optional[str]) -> int:
    if not record:
        return 0
    lookups = 0
    for tok in record.lower().split():
        body = tok.lstrip("+-~?")
        if (
            body in ("a", "mx", "ptr")
            or body.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "include:", "exists:", "redirect="))
        ):
            lookups += 1
    return lookups


def _audit_dkim_txt(record: Optional[str], selector: str) -> Dict[str, Any]:
    if not record:
        return {"selector": selector, "found": False, "status": "missing", "revoked": False, "flags": []}
    tags: Dict[str, str] = {}
    for chunk in record.split(";"):
        part = chunk.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    pub = tags.get("p", None)
    flags = [f.strip().lower() for f in tags.get("t", "").split(":") if f.strip()]
    if pub is None:
        return {"selector": selector, "found": True, "status": "invalid", "revoked": False, "flags": flags}
    if pub == "":
        return {"selector": selector, "found": True, "status": "revoked", "revoked": True, "flags": flags}
    status = "testing" if "y" in flags else "active"
    return {"selector": selector, "found": True, "status": status, "revoked": False, "flags": flags}


def check_spf_dmarc(domain: str, dkim_selectors: Optional[List[str]] = None) -> Dict[str, Any]:
    """Check and grade SPF, DMARC, MTA-STS, and optional DKIM selector records."""
    records = query_txt_record(domain)
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    spf_raw = spf[0] if spf else None
    spf_policy, spf_status = _classify_spf(spf_raw)
    spf_lookups = _count_spf_lookups(spf_raw)
    spf_warnings: List[str] = []
    if len(spf) > 1:
        spf_warnings.append(f"Multiple SPF records ({len(spf)}) violate RFC 7208 (permerror).")
        spf_status = "critical"
    if spf_lookups > 10:
        spf_warnings.append(f"SPF exceeds 10 DNS-lookup limit ({spf_lookups} lookups).")

    dmarc_records = query_txt_record(f"_dmarc.{domain}")
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]
    dmarc_raw = dmarc[0] if dmarc else None
    dmarc_policy, dmarc_status = _classify_dmarc(dmarc_raw)
    dmarc_warnings: List[str] = []
    if len(dmarc) > 1:
        dmarc_warnings.append(f"Multiple DMARC records ({len(dmarc)}) detected.")
    if dmarc_raw:
        if "rua=" not in dmarc_raw.lower():
            dmarc_warnings.append("Missing 'rua=' aggregate reporting URI.")
        m_pct = re.search(r"(?:^|;)\s*pct\s*=\s*(\d+)", dmarc_raw, re.IGNORECASE)
        if m_pct and int(m_pct.group(1)) < 100:
            dmarc_warnings.append(f"Partial DMARC enforcement (pct={m_pct.group(1)}%).")

    sts_records = [r for r in query_txt_record(f"_mta-sts.{domain}") if "stsv1" in r.lower()]
    sts_raw = sts_records[0] if sts_records else None

    result: Dict[str, Any] = {
        "spf_found": len(spf) > 0,
        "spf_count": len(spf),
        "spf_dns_lookups": spf_lookups,
        "spf_warnings": spf_warnings,
        "spf_record": redact_public_ips(spf_raw) if spf_raw else None,
        "spf_policy": spf_policy,
        "spf_status": spf_status,
        "dmarc_found": len(dmarc) > 0,
        "dmarc_warnings": dmarc_warnings,
        "dmarc_record": redact_public_ips(dmarc_raw) if dmarc_raw else None,
        "dmarc_policy": dmarc_policy,
        "dmarc_status": dmarc_status,
        "mta_sts_found": sts_raw is not None,
        "mta_sts_record": redact_public_ips(sts_raw) if sts_raw else None,
    }
    if dkim_selectors:
        dkim_list = []
        for sel in [s.strip() for s in dkim_selectors if s and s.strip()]:
            d_txts = [r for r in query_txt_record(f"{sel}._domainkey.{domain}") if "p=" in r.lower() or r.lower().startswith("v=dkim1")]
            dkim_list.append(_audit_dkim_txt(d_txts[0] if d_txts else None, sel))
        result["dkim"] = dkim_list
    return result


def probe_smtp_recipient(mx_host: str, recipient: str, sender: str = "verify@test.local",
                         port: int = 25, timeout: float = 6.0) -> Dict[str, Any]:
    """Connect to MX host, perform EHLO and test recipient acceptance."""
    for field_val in (mx_host, recipient, sender):
        if any(ch in field_val for ch in ("\r", "\n", "\x00")):
            raise ValueError("SMTP address/host contains forbidden control characters (CRLF/NUL).")
    info = {
        "mx_host": redact_public_ips(mx_host),
        "port": port,
        "connected": False,
        "banner": "",
        "starttls_supported": False,
        "rcpt_accepted": False,
        "smtp_code": 0,
        "response_message": ""
    }

    smtp: Optional[smtplib.SMTP] = None
    try:
        smtp = smtplib.SMTP(timeout=timeout)
        code, banner = smtp.connect(mx_host, port)
        info["connected"] = True
        banner_str = banner.decode('utf-8', errors='ignore') if isinstance(banner, bytes) else str(banner)
        info["banner"] = redact_public_ips(banner_str)

        # EHLO
        smtp.ehlo("tester.local")
        info["starttls_supported"] = smtp.has_extn("STARTTLS")

        # MAIL FROM
        c_mail, msg_mail = smtp.mail(sender)
        if c_mail == 250:
            c_rcpt, msg_rcpt = smtp.rcpt(recipient)
            info["smtp_code"] = c_rcpt
            rcpt_str = msg_rcpt.decode('utf-8', errors='ignore') if isinstance(msg_rcpt, bytes) else str(msg_rcpt)
            info["response_message"] = redact_public_ips(rcpt_str)
            info["rcpt_accepted"] = (c_rcpt == 250)
        else:
            info["smtp_code"] = c_mail
            mail_str = msg_mail.decode('utf-8', errors='ignore') if isinstance(msg_mail, bytes) else str(msg_mail)
            info["response_message"] = redact_public_ips(mail_str)

    except smtplib.SMTPConnectError as e:
        info["response_message"] = f"SMTP Connect Error: {redact_public_ips(str(e))}"
    except socket.timeout:
        info["response_message"] = "Connection Timed Out"
    except Exception as e:
        info["response_message"] = f"Probe Error: {redact_public_ips(str(e))}"
    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass

    return info


def verify_email_deliverability(
    email: str,
    check_mailbox: bool = False,
    dkim_selectors: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Perform comprehensive deliverability check for given email."""
    if any(ch in email for ch in ("\r", "\n", "\x00")):
        return {"error": "Invalid email syntax: forbidden control characters (CRLF/NUL)"}
    if "@" not in email:
        return {"error": "Invalid email syntax: missing '@'"}

    local_part, domain = email.strip().split("@", 1)
    domain = domain.strip().lower().rstrip(".")
    if not local_part.strip() or not domain or any(ch.isspace() for ch in domain):
        return {"error": "Invalid email syntax: malformed local-part or domain"}

    mx_list = get_mx_hosts(domain)
    dns_sec = check_spf_dmarc(domain, dkim_selectors=dkim_selectors)

    report = {
        "email": email,
        "domain": domain,
        "mx_hosts": mx_list,
        "security": dns_sec,
        "mailbox_check": None
    }

    if check_mailbox and mx_list:
        primary_mx = mx_list[0][1]
        probe = probe_smtp_recipient(primary_mx, email)
        report["mailbox_check"] = probe

    # Calculate deliverability readiness score
    score = 0
    if mx_list:
        score += 40
    if dns_sec["spf_found"]:
        spf_pts = {"strong": 30, "moderate": 25, "weak": 15, "critical": 5}.get(dns_sec["spf_status"], 20)
        score += spf_pts
    if dns_sec["dmarc_found"]:
        dmarc_pts = {"strong": 30, "moderate": 25, "weak": 15, "invalid": 5}.get(dns_sec["dmarc_status"], 20)
        score += dmarc_pts
    report["deliverability_score"] = score

    return report


def main():
    parser = argparse.ArgumentParser(
        description="SMTP Handshake & Deliverability Pre-Flight Inspector"
    )
    parser.add_argument("email", help="Target email address or domain (e.g. user@example.com)")
    parser.add_argument("--probe-mailbox", "-p", action="store_true",
                        help="Execute live SMTP handshake and RCPT TO check on port 25")
    parser.add_argument("--dkim-selector", action="append", default=[],
                        help="DKIM selector(s) to inspect (repeatable)")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")

    args = parser.parse_args()
    target = args.email if "@" in args.email else f"postmaster@{args.email}"

    data = verify_email_deliverability(
        target,
        check_mailbox=args.probe_mailbox,
        dkim_selectors=args.dkim_selector or None,
    )

    if args.json:
        print(json.dumps(data, indent=2))
        return

    print(f"\n[*] Deliverability Pre-flight for: {data['email']}")
    print(f"[*] Deliverability Health Score: {data.get('deliverability_score', 0)}/100")
    
    print("\n--- MX Host Records ---")
    if data["mx_hosts"]:
        for pref, host in data["mx_hosts"]:
            print(f"  Priority {pref:>3}: {host}")
    else:
        print("  [-] No MX records found.")

    print("\n--- Domain Email Authentication ---")
    sec = data["security"]
    print(f"  SPF Record   : {'[PASS] ' + sec['spf_record'] if sec['spf_found'] else '[FAIL] No SPF found'}")
    print(f"  DMARC Policy : {'[PASS] ' + sec['dmarc_record'] if sec['dmarc_found'] else '[FAIL] No DMARC found'}")

    if data.get("mailbox_check"):
        mb = data["mailbox_check"]
        print("\n--- Live SMTP Handshake Audit ---")
        print(f"  Target MX Host     : {mb['mx_host']}")
        print(f"  Connected          : {mb['connected']}")
        print(f"  STARTTLS Supported : {mb['starttls_supported']}")
        print(f"  Recipient Accepted : {mb['rcpt_accepted']}")
        print(f"  SMTP Response      : {mb['smtp_code']} {mb['response_message']}")


if __name__ == "__main__":
    main()
