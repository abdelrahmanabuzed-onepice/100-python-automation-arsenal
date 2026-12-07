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

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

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
    "ms-msdt:",
    "ms-appinstaller:",
    "search-ms:",
    "smb:",
    "cmd:",
)
_METADATA_URI_RE = re.compile(
    r"(?i)(?:(?:::ffff:)?169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.goog|instance-data)"
)
_WIN_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n]+)",
    re.IGNORECASE,
)
_LINUX_HOME_RE = re.compile(r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\r\n\s\"'<>]+)")


def _redact_pdf_paths(text: str) -> str:
    if not text:
        return text
    cleaned = _WIN_PATH_RE.sub(r"\1[REDACTED-USER]", text)
    return _LINUX_HOME_RE.sub(r"\1[REDACTED-USER]", cleaned)


def _classify_uri_risk(raw_uri: str) -> Optional[str]:
    decoded = unquote(raw_uri or "")
    compact = re.sub(r"[\x00-\x20]+", "", decoded.strip()).lower()
    if compact.startswith(_DANGEROUS_URI_SCHEMES):
        return "/DangerousURI"
    if _METADATA_URI_RE.search(compact):
        return "/MetadataURI"
    return None


def _detect_risky_objects(reader: Any) -> List[str]:
    """Read-only scan for active PDF scripting/auto-launch/embedded action keys and dangerous URIs."""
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
        for page in reader.pages:
            for key in ("/AA", "/JavaScript", "/JS"):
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
                        act = annot.get("/A")
                        if hasattr(act, "get_object"):
                            act = act.get_object()
                        if isinstance(act, dict):
                            s = str(act.get("/S") or "")
                            if s in _RISKY_ACTIONS:
                                found.add(s)
                            if s == "/URI":
                                uri_risk = _classify_uri_risk(str(act.get("/URI") or ""))
                                if uri_risk:
                                    found.add(uri_risk)
    except Exception:
        pass
    return sorted(found)


def audit_pdf_metadata(pdf_path: str) -> Dict[str, Any]:
    """Extract Document Info metadata, XMP presence, and active PDF risk indicators."""
    if not PdfReader:
        raise ImportError("pypdf is required to read PDF metadata.")

    p = Path(pdf_path)
    if not p.exists():
        raise FileNotFoundError(f"File not found: {_redact_pdf_paths(pdf_path)}")

    reader = PdfReader(str(p))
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
        "file": _redact_pdf_paths(str(p)),
        "total_pages": len(reader.pages),
        "is_encrypted": reader.is_encrypted,
        "has_xmp_metadata": has_xmp,
        "risk_flags": risk_flags,
        "metadata_count": len(meta_dict),
        "metadata": meta_dict,
    }


def _strip_page_active_triggers(page: Any) -> None:
    """Remove page /AA and annotations carrying /JavaScript, /Launch, /SubmitForm, /GoToR, or dangerous URIs."""
    try:
        if "/AA" in page:
            del page["/AA"]
        annots = page.get("/Annots")
        if not isinstance(annots, list):
            return
        from pypdf.generic import ArrayObject, NameObject
        kept = []
        for ref in annots:
            try:
                obj = ref.get_object() if hasattr(ref, "get_object") else ref
                if isinstance(obj, dict) and "/AA" in obj:
                    del obj["/AA"]
                act = obj.get("/A") if isinstance(obj, dict) else None
                if hasattr(act, "get_object"):
                    act = act.get_object()
                if isinstance(act, dict):
                    s = str(act.get("/S") or "")
                    if s in _RISKY_ACTIONS:
                        continue
                    if s == "/URI" and _classify_uri_risk(str(act.get("/URI") or "")) is not None:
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

    inp = Path(input_path)
    if not inp.exists():
        raise FileNotFoundError(f"Input file not found: {_redact_pdf_paths(input_path)}")

    reader = PdfReader(str(inp))
    writer = PdfWriter()

    for page in reader.pages:
        added_page = writer.add_page(page)
        _strip_page_active_triggers(added_page)

    # Clear Document Info dictionary and remove any XMP /Metadata stream on catalog
    if DictionaryObject is not None:
        writer._info = writer._add_object(DictionaryObject())
    else:
        writer.add_metadata({})
    if hasattr(writer, "_root_object") and "/Metadata" in writer._root_object:
        del writer._root_object["/Metadata"]

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".scrub_", suffix=".pdf", dir=str(out.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            writer.write(f)
        os.replace(tmp_path, out)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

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
            failed.append(f"{pdf_file.name}: {exc}")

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
            print(f"[!] Audit error: {e}", file=sys.stderr)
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
            print(f"[!] Scrubbing error: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
