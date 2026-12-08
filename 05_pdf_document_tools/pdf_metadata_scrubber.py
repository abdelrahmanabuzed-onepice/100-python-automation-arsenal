#!/usr/bin/env python3
"""
PDF Metadata, XMP & Active-Content Privacy Scrubber
===================================================
Audit and purge metadata, author trails, hidden XMP streams, and active triggers:
- Inspect Document Info dictionaries and embedded XMP XML streams
- Detect active/risky PDF objects (/JavaScript, /JS, /OpenAction, /AA, /Launch)
- Neutralize Info + XMP metadata via atomic temp-file writes (safe for in-place)
- Supports single-file and batch directory processing with clean `--json`

Keywords: pdf metadata, privacy scrubber, anonymize pdf, redact metadata, pdf privacy
"""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import unquote, urlsplit

try:
    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DictionaryObject
except ImportError:
    try:
        from PyPDF2 import PdfReader, PdfWriter  # type: ignore
        from PyPDF2.generic import DictionaryObject  # type: ignore
    except ImportError:
        PdfReader = None  # type: ignore
        PdfWriter = None  # type: ignore
        DictionaryObject = None  # type: ignore

_RISKY_ACTIONS = (
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/RichMedia",
    "/Screen",
    "/Rendition",
    "/Movie",
    "/Sound",
    "/FileAttachment",
    "/SubmitForm",
    "/GoToR",
    "/GoToE",
    "/ImportData",
    "/EmbeddedFiles",
    "/XFA",
)
_DANGEROUS_URI_SCHEMES = (
    "javascript:",
    "vbscript:",
    "data:",
    "file:",
    "mhtml:",
    "ms-msdt:",
    "ms-appinstaller:",
    "ms-cxh:",
    "ms-cxh-full:",
    "ms-officecmd:",
    "ms-word:",
    "ms-excel:",
    "ms-powerpoint:",
    "ms-visio:",
    "ms-project:",
    "ms-access:",
    "powershell:",
    "jscript:",
    "search-ms:",
    "smb:",
    "cmd:",
)
_METADATA_URI_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
})
_IMDS_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_ALIBABA_IMDS = ipaddress.ip_address("100.100.100.200")
_AZURE_WIRESERVER = ipaddress.ip_address("168.63.129.16")
_ORACLE_IMDS = ipaddress.ip_address("192.0.0.192")
_EC2_V6_IMDS = ipaddress.ip_address("fd00:ec2::254")
_METADATA_URI_RE = re.compile(
    r"(?i)(?:(?:::ffff:)?(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|168\.63\.129\.16|192\.0\.0\.192)|fd00:ec2::254|metadata\.google\.internal|metadata\.goog|metadata\.azure\.internal|metadata\.tencentyun\.com|instance-data)"
)
_WIN_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\"|'|\s))([^\\/:*?\"<>|\r\n;\]},]+)",
    re.IGNORECASE,
)
_LINUX_HOME_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;|,|\]|\}|\"|'|\s))([^/\r\n\s\"'<>;\]},]+)"
)


_MAX_PDF_BYTES = 64 * 1024 * 1024


def _is_symlink_or_reparse(path_val: str | Path) -> bool:
    s = str(path_val or "")
    if not s:
        return False
    if os.path.islink(s):
        return True
    try:
        st = os.lstat(s)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag in (0, 0xA0000003, 0xA000000C)
    return False


def _has_symlink_or_reparse_ancestor(path_val: str | Path) -> bool:
    raw = str(path_val or "")
    if not raw.strip():
        return True
    try:
        cur = Path(os.path.abspath(raw))
    except (OSError, ValueError):
        return True
    for anc in (cur, *cur.parents):
        if anc.parent == anc:
            continue
        if _is_symlink_or_reparse(anc):
            return True
    return False


def _close_pdf_reader(reader: Any) -> None:
    if reader is None:
        return
    stream = getattr(reader, "stream", None)
    if stream is not None and hasattr(stream, "close"):
        try:
            stream.close()
        except OSError:
            pass


def _redact_pdf_paths(text: str) -> str:
    if not text:
        return text
    cleaned = _WIN_PATH_RE.sub(r"\1[REDACTED-USER]", text)
    return _LINUX_HOME_RE.sub(r"\1[REDACTED-USER]", cleaned)


def _is_imds_uri_host(host: str) -> bool:
    clean = (host or "").strip().strip("[]").rstrip(".").split("%", 1)[0].lower()
    if not clean or any(ch.isspace() for ch in clean):
        return False
    if clean in _METADATA_URI_HOSTS or clean.endswith(".internal"):
        return True
    addr = None
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(clean))
        except OSError:
            return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_link_local or addr.is_unspecified or addr.is_multicast or addr in (_ALIBABA_IMDS, _AZURE_WIRESERVER, _ORACLE_IMDS, _EC2_V6_IMDS):
        return True
    return isinstance(addr, ipaddress.IPv4Address) and addr in _IMDS_V4_NET


def _classify_uri_risk(raw_uri: str) -> Optional[str]:
    decoded = unquote(raw_uri or "")
    compact = re.sub(r"[\x00-\x20]+", "", decoded.strip()).lower()
    if compact.startswith(_DANGEROUS_URI_SCHEMES):
        return "/DangerousURI"
    if _METADATA_URI_RE.search(compact):
        return "/MetadataURI"
    try:
        host = urlsplit(compact).hostname or ""
    except ValueError:
        host = ""
    if host and _is_imds_uri_host(host):
        return "/MetadataURI"
    return None


def _collect_action_risks(act: Any, found: set[str], depth: int = 0) -> bool:
    """Record risky triggers on an annotation action tree and return True if any trigger must be stripped."""
    if depth > 8 or act is None:
        return False
    if hasattr(act, "get_object"):
        act = act.get_object()
    if isinstance(act, list):
        risky = False
        for item in act:
            if _collect_action_risks(item, found, depth + 1):
                risky = True
        return risky
    if not isinstance(act, dict):
        return False
    risky = False
    s = str(act.get("/S") or "")
    if s in _RISKY_ACTIONS:
        found.add(s)
        risky = True
    for k in ("/JS", "/JavaScript", "/RichMedia"):
        if k in act:
            found.add(k)
            risky = True
    if s == "/URI":
        uri_risk = _classify_uri_risk(str(act.get("/URI") or ""))
        if uri_risk:
            found.add(uri_risk)
            risky = True
    if "/Next" in act and _collect_action_risks(act.get("/Next"), found, depth + 1):
        risky = True
    return risky


def _collect_form_field_risks(
    fields_obj: Any,
    found: Set[str],
    depth: int = 0,
    seen: Optional[Set[Any]] = None,
) -> None:
    """Recursively collect /AA, direct /JS|/JavaScript, and risky /A triggers across nested AcroForm /Fields and /Kids."""
    if depth > 12 or fields_obj is None:
        return
    if seen is None:
        seen = set()
    if hasattr(fields_obj, "get_object"):
        fields_obj = fields_obj.get_object()
    if not isinstance(fields_obj, list):
        return
    for fld_ref in fields_obj:
        if hasattr(fld_ref, "idnum") and hasattr(fld_ref, "generation"):
            ref_key: Any = ("ref", fld_ref.idnum, fld_ref.generation)
            if ref_key in seen:
                continue
            seen.add(ref_key)
        fld = fld_ref.get_object() if hasattr(fld_ref, "get_object") else fld_ref
        if isinstance(fld, dict):
            obj_id = ("obj", id(fld))
            if obj_id in seen:
                continue
            seen.add(obj_id)
            for field_danger in ("/AA", "/JS", "/JavaScript"):
                if field_danger in fld:
                    found.add(field_danger)
            _collect_action_risks(fld.get("/A"), found)
            if "/Kids" in fld:
                _collect_form_field_risks(fld.get("/Kids"), found, depth + 1, seen)


def _detect_risky_objects(reader: Any) -> List[str]:
    """Read-only scan for active PDF scripting/auto-launch/embedded action keys, RichMedia, and dangerous URIs."""
    found: set[str] = set()
    try:
        root = reader.trailer.get("/Root")
        if hasattr(root, "get_object"):
            root = root.get_object()
        if isinstance(root, dict):
            for key in _RISKY_ACTIONS:
                if key in root:
                    found.add(key)
            names = root.get("/Names")
            if hasattr(names, "get_object"):
                names = names.get_object()
            if isinstance(names, dict) and "/JavaScript" in names:
                found.add("/JavaScript")
            if isinstance(names, dict) and "/EmbeddedFiles" in names:
                found.add("/EmbeddedFiles")
            acro = root.get("/AcroForm")
            if hasattr(acro, "get_object"):
                acro = acro.get_object()
            if isinstance(acro, dict):
                if "/CO" in acro:
                    found.add("/AcroFormCO")
                _collect_form_field_risks(acro.get("/Fields"), found)
        for page in reader.pages:
            for key in ("/AA", "/JavaScript", "/JS", "/Metadata", "/PieceInfo"):
                if key in page:
                    found.add(key)
            annots = page.get("/Annots") or []
            if hasattr(annots, "get_object"):
                annots = annots.get_object()
            if isinstance(annots, list):
                for annot_ref in annots:
                    annot = annot_ref.get_object() if hasattr(annot_ref, "get_object") else annot_ref
                    if isinstance(annot, dict):
                        if "/AA" in annot:
                            found.add("/AA")
                        subtype = str(annot.get("/Subtype") or "")
                        if subtype in ("/RichMedia", "/Screen", "/FileAttachment", "/Movie", "/Sound"):
                            found.add(subtype)
                        _collect_action_risks(annot.get("/A"), found)
    except Exception:
        pass
    return sorted(found)


def _read_safe_pdf_bytes(pdf_path: str | Path, *, label: str = "PDF") -> bytes:
    """Safely read PDF bytes with fail-closed symlink/reparse checks, S_ISREG, lstat/fstat TOCTOU parity, and size cap."""
    s_val = str(pdf_path or "")
    if not s_val.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in s_val):
        raise ValueError(f"Invalid {label} path.")
    if _is_symlink_or_reparse(s_val) or _has_symlink_or_reparse_ancestor(s_val):
        raise ValueError(f"Refusing symlink/reparse {label} path: {_redact_pdf_paths(s_val)}")
    limit = int(_MAX_PDF_BYTES)
    try:
        st = os.lstat(s_val)
    except FileNotFoundError:
        raise FileNotFoundError(f"File not found: {_redact_pdf_paths(s_val)}")
    except OSError as exc:
        raise ValueError(f"Unable to inspect {label} file {_redact_pdf_paths(s_val)}: {_redact_pdf_paths(str(exc))}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular {label} path: {_redact_pdf_paths(s_val)}")
    if getattr(st, "st_size", 0) > limit:
        raise ValueError(f"PDF exceeds maximum allowed size ({limit} bytes): {_redact_pdf_paths(s_val)}")
    with open(s_val, "rb") as handle:
        fst = os.fstat(handle.fileno())
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular {label} descriptor: {_redact_pdf_paths(s_val)}")
        if hasattr(st, "st_dev") and hasattr(st, "st_ino") and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError(f"PDF changed between validation and open (TOCTOU): {_redact_pdf_paths(s_val)}")
        if getattr(fst, "st_size", 0) > limit:
            raise ValueError(f"PDF exceeds maximum allowed size ({limit} bytes): {_redact_pdf_paths(s_val)}")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"PDF exceeds maximum allowed size ({limit} bytes): {_redact_pdf_paths(s_val)}")
    return data


def _scrub_form_fields(
    fields_obj: Any,
    depth: int = 0,
    seen: Optional[Set[Any]] = None,
) -> None:
    """Recursively strip /AA, direct /JS|/JavaScript, and dangerous /A actions across nested AcroForm /Fields and /Kids."""
    if depth > 12 or fields_obj is None:
        return
    if seen is None:
        seen = set()
    if hasattr(fields_obj, "get_object"):
        fields_obj = fields_obj.get_object()
    if not isinstance(fields_obj, list):
        return
    for fld_ref in fields_obj:
        if hasattr(fld_ref, "idnum") and hasattr(fld_ref, "generation"):
            ref_key: Any = ("ref", fld_ref.idnum, fld_ref.generation)
            if ref_key in seen:
                continue
            seen.add(ref_key)
        fld = fld_ref.get_object() if hasattr(fld_ref, "get_object") else fld_ref
        if isinstance(fld, dict):
            obj_id = ("obj", id(fld))
            if obj_id in seen:
                continue
            seen.add(obj_id)
            for field_danger in ("/AA", "/JS", "/JavaScript"):
                if field_danger in fld:
                    del fld[field_danger]
            if _collect_action_risks(fld.get("/A"), set()):
                del fld["/A"]
            if "/Kids" in fld:
                _scrub_form_fields(fld.get("/Kids"), depth + 1, seen)


def audit_pdf_metadata(pdf_path: str) -> Dict[str, Any]:
    """Extract Document Info metadata, XMP presence, and active PDF risk indicators."""
    if not PdfReader:
        raise ImportError("pypdf is required to read PDF metadata.")

    raw_bytes = _read_safe_pdf_bytes(pdf_path, label="PDF")
    reader = PdfReader(io.BytesIO(raw_bytes))
    try:
        raw_meta = reader.metadata or {}
        meta_dict: Dict[str, str] = {}

        for k, v in raw_meta.items():
            clean_key = str(k).lstrip("/")
            if v is not None and str(v) != "":
                meta_dict[clean_key] = _redact_pdf_paths(str(v))

        has_xmp = False
        try:
            root = reader.trailer.get("/Root")
            if hasattr(root, "get_object"):
                root = root.get_object()
            if isinstance(root, dict) and "/Metadata" in root:
                has_xmp = True
            elif getattr(reader, "xmp_metadata", None) is not None:
                has_xmp = True
        except Exception:
            pass

        risk_flags = _detect_risky_objects(reader)

        return {
            "file": _redact_pdf_paths(str(pdf_path)),
            "total_pages": len(reader.pages),
            "is_encrypted": reader.is_encrypted,
            "has_xmp_metadata": has_xmp,
            "risk_flags": risk_flags,
            "metadata_count": len(meta_dict),
            "metadata": meta_dict,
        }
    finally:
        _close_pdf_reader(reader)


def _strip_page_active_triggers(page: Any) -> None:
    """Remove page /AA and annotations carrying /JavaScript, /Launch, /SubmitForm, /GoToR, or dangerous URIs."""
    try:
        for pkey in ("/AA", "/Metadata", "/PieceInfo"):
            if pkey in page:
                del page[pkey]
        annots = page.get("/Annots")
        if not isinstance(annots, list):
            return
        from pypdf.generic import ArrayObject, NameObject
        kept = []
        for ref in annots:
            try:
                obj = ref.get_object() if hasattr(ref, "get_object") else ref
                if isinstance(obj, dict):
                    if "/AA" in obj:
                        del obj["/AA"]
                    if str(obj.get("/Subtype") or "") in ("/RichMedia", "/Screen", "/FileAttachment", "/Movie", "/Sound"):
                        continue
                    if _collect_action_risks(obj.get("/A"), set()):
                        continue
                kept.append(ref)
            except Exception:
                continue
        if kept:
            page[NameObject("/Annots")] = ArrayObject(kept)
        elif "/Annots" in page:
            del page["/Annots"]
    except Exception:
        pass


def scrub_pdf_metadata(input_path: str, output_path: str) -> bool:
    """Read PDF, neutralize Info, XMP metadata, and active triggers atomically."""
    if not PdfWriter or not PdfReader:
        raise ImportError("pypdf is required to write sanitized PDF.")

    s_out = str(output_path or "")
    if not s_out.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in s_out):
        raise ValueError("Invalid PDF output path.")
    if _is_symlink_or_reparse(s_out) or _has_symlink_or_reparse_ancestor(s_out):
        raise ValueError(f"Refusing symlink/reparse PDF output path: {_redact_pdf_paths(s_out)}")

    raw_bytes = _read_safe_pdf_bytes(input_path, label="PDF input")
    reader = PdfReader(io.BytesIO(raw_bytes))
    try:
        writer = PdfWriter()

        for page in reader.pages:
            added_page = writer.add_page(page)
            _strip_page_active_triggers(added_page)

        # Clear Document Info dictionary and remove any XMP /Metadata stream or active keys on catalog
        if DictionaryObject is not None:
            writer._info = writer._add_object(DictionaryObject())
        else:
            writer.add_metadata({})
        if hasattr(writer, "_root_object"):
            for root_key in ("/Metadata", "/OpenAction", "/AA", "/Names", "/PieceInfo"):
                if root_key in writer._root_object:
                    del writer._root_object[root_key]
            acro = writer._root_object.get("/AcroForm")
            if hasattr(acro, "get_object"):
                acro = acro.get_object()
            if isinstance(acro, dict):
                if "/CO" in acro:
                    del acro["/CO"]
                _scrub_form_fields(acro.get("/Fields"))

        out = Path(output_path)
        if _is_symlink_or_reparse(out.parent) or _has_symlink_or_reparse_ancestor(out.parent):
            raise ValueError(f"Refusing symlink/reparse output directory: {_redact_pdf_paths(str(out.parent))}")
        out.parent.mkdir(parents=True, exist_ok=True)
        if _is_symlink_or_reparse(out.parent) or _has_symlink_or_reparse_ancestor(out.parent) or _is_symlink_or_reparse(out):
            raise ValueError(f"Refusing symlink/reparse output directory: {_redact_pdf_paths(str(out.parent))}")
        fd, tmp_name = tempfile.mkstemp(prefix=".scrub_", suffix=".pdf", dir=str(out.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                writer.write(f)
                f.flush()
                os.fsync(f.fileno())
            if _is_symlink_or_reparse(out):
                raise ValueError(f"Refusing symlink/reparse output path: {_redact_pdf_paths(str(out))}")
            os.replace(tmp_path, out)
        except BaseException:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
    finally:
        _close_pdf_reader(reader)

    return True


def scrub_directory(input_dir: str, output_dir: str) -> Dict[str, Any]:
    """Batch-scrub all *.pdf files in input_dir into output_dir."""
    src_dir = Path(input_dir)
    dst_dir = Path(output_dir)
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Input directory not found: {input_dir}")

    dst_dir.mkdir(parents=True, exist_ok=True)
    processed = 0
    failed: List[str] = []
    for pdf_file in sorted(src_dir.glob("*.pdf")):
        try:
            scrub_pdf_metadata(str(pdf_file), str(dst_dir / pdf_file.name))
            processed += 1
        except Exception as exc:
            failed.append(_redact_pdf_paths(f"{pdf_file.name}: {exc}"))

    return {"processed": processed, "failed": failed, "output_dir": str(dst_dir)}


def main():
    parser = argparse.ArgumentParser(
        description="PDF Metadata, XMP & Active-Content Privacy Scrubber"
    )
    parser.add_argument("action", choices=["audit", "scrub"],
                        help="Action: 'audit' (view metadata & risks) or 'scrub' (strip & sanitize)")
    parser.add_argument("input", help="Source PDF file or folder (when --batch is set)")
    parser.add_argument("--output", "-o", default=None,
                        help="Destination PDF file or folder")
    parser.add_argument("--in-place", action="store_true",
                        help="Scrub file safely in-place (overwrites source atomically)")
    parser.add_argument("--batch", action="store_true",
                        help="Process all PDFs inside the input folder")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")

    args = parser.parse_args()

    if args.action == "audit":
        try:
            info = audit_pdf_metadata(args.input)
        except Exception as e:
            print(_redact_pdf_paths(f"[!] Audit error: {e}"), file=sys.stderr)
            sys.exit(1)

        if args.json:
            print(json.dumps(info, indent=2, ensure_ascii=False))
            return

        print(f"\n=== PDF Privacy Audit: {Path(args.input).name} ===")
        print(
            f"  Pages: {info['total_pages']} | Info Fields: {info['metadata_count']} | "
            f"XMP Stream: {info['has_xmp_metadata']} | Risk Flags: {info['risk_flags'] or 'None'}"
        )
        if not info["metadata"]:
            print("  [+] No embedded Document Info metadata detected.")
        else:
            print("\n  Exposed Metadata Fields:")
            for k, v in info["metadata"].items():
                print(f"    - {k:<18}: {v}")

    elif args.action == "scrub":
        if args.batch:
            out_dir = args.output or args.input
            try:
                batch_res = scrub_directory(args.input, out_dir)
                if args.json:
                    print(json.dumps(batch_res, indent=2, ensure_ascii=False))
                else:
                    print(f"[+] Batch scrubbed {batch_res['processed']} PDF(s) -> {batch_res['output_dir']}")
                    if batch_res["failed"]:
                        print(f"[!] Failures: {batch_res['failed']}")
            except Exception as e:
                print(f"[!] Batch scrub error: {e}", file=sys.stderr)
                sys.exit(1)
            return

        dest = args.input if args.in_place else args.output
        if not dest:
            print("[!] Error: '--output' (or '--in-place') is required for scrub action.", file=sys.stderr)
            sys.exit(1)
        try:
            scrub_pdf_metadata(args.input, dest)
            if args.json:
                print(json.dumps({"scrubbed": True, "output": str(dest)}, indent=2, ensure_ascii=False))
            else:
                print(f"[+] Successfully scrubbed metadata. Sanitized file -> {dest}")
        except Exception as e:
            print(_redact_pdf_paths(f"[!] Scrubbing error: {e}"), file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
