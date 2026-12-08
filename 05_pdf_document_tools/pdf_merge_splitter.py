#!/usr/bin/env python3
"""
High-Speed PDF Merger, Splitter & Page Extractor
================================================
Local document manipulation utility for office workflows and confidentiality:
- Merge multiple PDF files into a single structured document
- Split and slice PDFs by page numbers, intervals, or custom ranges (e.g. '1-3,5,8-10')
- Rotate pages in increments of 90 degrees
- 100% offline and telemetry-free

Keywords: pdf merger, pdf splitter, page extractor, pdf tools, office automation
"""

from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
import argparse
from pathlib import Path
from typing import Any, List, Optional

try:
    from pypdf import PdfReader, PdfWriter
except ImportError:
    try:
        from PyPDF2 import PdfReader, PdfWriter
    except ImportError:
        PdfReader = None
        PdfWriter = None


_MAX_PDF_BYTES = 64 * 1024 * 1024
_WIN_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\"|'|\s))([^\\/:*?\"<>|\r\n;\]},]+)",
    re.IGNORECASE,
)


def _redact_path(text: str) -> str:
    return _WIN_PATH_RE.sub(r"\1[REDACTED-USER]", str(text or ""))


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


def _validate_pdf_path(path_val: object, *, label: str = "PDF path") -> str:
    if not isinstance(path_val, str) or not path_val.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in path_val):
        raise ValueError(f"Invalid empty or control-character {label}.")
    if _is_symlink_or_reparse(path_val) or _has_symlink_or_reparse_ancestor(path_val):
        raise ValueError(_redact_path(f"Refusing symlink/reparse {label}: {path_val}"))
    return path_val


def _close_pdf_reader(reader: Any) -> None:
    if reader is None:
        return
    stream = getattr(reader, "stream", None)
    if stream is not None and hasattr(stream, "close"):
        try:
            stream.close()
        except OSError:
            pass


def parse_page_range(range_str: str, total_pages: int) -> List[int]:
    """Parse string range like '1-3,5,8-10', '2-end', 'all' into 0-indexed list of page numbers."""
    if range_str.strip().lower() in ("all", "*"):
        return list(range(total_pages))

    pages = []
    parts = range_str.split(",")
    for p in parts:
        p = p.strip().lower()
        if "-" in p:
            start_s, end_s = p.split("-", 1)
            start_s = start_s.strip()
            end_s = end_s.strip()
            start_num = int(start_s) if start_s and start_s.isdigit() else 1
            if end_s in ("", "end", "max"):
                end_num = total_pages
            elif end_s.isdigit():
                end_num = int(end_s)
            else:
                end_num = total_pages
            for i in range(start_num, end_num + 1):
                if 1 <= i <= total_pages:
                    pages.append(i - 1)
        elif p in ("end", "last"):
            if total_pages >= 1:
                pages.append(total_pages - 1)
        elif p.isdigit():
            val = int(p)
            if 1 <= val <= total_pages:
                pages.append(val - 1)
    return sorted(list(dict.fromkeys(pages)))


def merge_pdfs(pdf_paths: List[str], output_path: str) -> int:
    """Merge multiple PDF files in given sequence using atomic write safety."""
    if not PdfWriter or not PdfReader:
        raise ImportError("pypdf is required for PDF operations.")
    if not isinstance(pdf_paths, (list, tuple)) or not pdf_paths:
        raise ValueError("pdf_paths must be a non-empty list of PDF file paths.")
    _validate_pdf_path(output_path, label="output PDF path")
    out = Path(output_path)
    out_real = os.path.realpath(output_path)
    if _is_symlink_or_reparse(out.parent):
        raise ValueError(_redact_path(f"Refusing symlink/reparse output directory: {out.parent}"))

    clean_inputs: List[Path] = []
    for raw_p in pdf_paths:
        _validate_pdf_path(raw_p, label="input PDF path")
        if os.path.realpath(raw_p) == out_real:
            raise ValueError("Output PDF path cannot overwrite an active input PDF.")
        clean_inputs.append(Path(raw_p))

    writer = PdfWriter()
    total_added = 0
    readers: List[Any] = []
    try:
        for p in clean_inputs:
            if not p.exists():
                print(_redact_path(f"[!] Warning: Skipping missing file '{p}'"), file=sys.stderr)
                continue
            if p.stat().st_size > _MAX_PDF_BYTES:
                raise ValueError(_redact_path(f"PDF exceeds maximum allowed size ({_MAX_PDF_BYTES} bytes): {p}"))
            reader = PdfReader(str(p))
            readers.append(reader)
            for page in reader.pages:
                writer.add_page(page)
                total_added += 1

        out.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".merge_", suffix=".pdf", dir=str(out.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                writer.write(f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, out)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    finally:
        for r in readers:
            _close_pdf_reader(r)

    return total_added


def split_pdf(input_path: str, output_path: str, pages_spec: str, rotate_deg: int = 0) -> int:
    """Extract page ranges from PDF and optionally rotate using atomic write safety."""
    if not PdfWriter or not PdfReader:
        raise ImportError("pypdf is required for PDF operations.")
    if isinstance(rotate_deg, bool) or not isinstance(rotate_deg, int):
        raise ValueError("rotate_deg must be an integer (0, 90, 180, or 270).")
    _validate_pdf_path(input_path, label="input PDF path")
    _validate_pdf_path(output_path, label="output PDF path")
    inp = Path(input_path)
    if not inp.exists():
        raise FileNotFoundError(_redact_path(f"Input file not found: {input_path}"))
    if inp.stat().st_size > _MAX_PDF_BYTES:
        raise ValueError(_redact_path(f"PDF exceeds maximum allowed size ({_MAX_PDF_BYTES} bytes): {input_path}"))
    out = Path(output_path)
    if _is_symlink_or_reparse(out.parent):
        raise ValueError(_redact_path(f"Refusing symlink/reparse output directory: {out.parent}"))

    reader = PdfReader(str(inp))
    try:
        total_in_doc = len(reader.pages)
        selected_indices = parse_page_range(pages_spec, total_in_doc)

        if not selected_indices:
            raise ValueError(f"No valid pages selected by range '{pages_spec}' (Total pages: {total_in_doc})")

        writer = PdfWriter()
        for idx in selected_indices:
            page = reader.pages[idx]
            if rotate_deg in (90, 180, 270):
                page.rotate(rotate_deg)
            writer.add_page(page)

        out.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".split_", suffix=".pdf", dir=str(out.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                writer.write(f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, out)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
    finally:
        _close_pdf_reader(reader)

    return len(selected_indices)


def get_pdf_info(input_path: str) -> None:
    """Print structural document details."""
    _validate_pdf_path(input_path, label="input PDF path")
    inp = Path(input_path)
    if not inp.exists():
        print(_redact_path(f"[!] File not found: {input_path}"), file=sys.stderr)
        return
    reader = PdfReader(str(inp))
    try:
        print(f"\n=== PDF Document Summary: {inp.name} ===")
        print(f"  Total Pages : {len(reader.pages)}")
        print(f"  Encrypted   : {reader.is_encrypted}")
        if reader.pages:
            box = reader.pages[0].mediabox
            print(f"  Dimensions  : {round(float(box.width))} x {round(float(box.height))} pt")
    finally:
        _close_pdf_reader(reader)


def main():
    parser = argparse.ArgumentParser(
        description="High-Speed PDF Merger, Splitter & Page Extractor"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Merge command
    merge_p = subparsers.add_parser("merge", help="Merge multiple PDFs into one")
    merge_p.add_argument("files", nargs="+", help="PDF files to merge in order")
    merge_p.add_argument("--output", "-o", required=True, help="Destination merged PDF path")

    # Split / Extract command
    split_p = subparsers.add_parser("extract", help="Extract page ranges from PDF")
    split_p.add_argument("input", help="Source PDF file")
    split_p.add_argument("--pages", "-p", required=True,
                         help="Page specification (e.g. '1-3', '1,4,7-9', '2-end')")
    split_p.add_argument("--rotate", "-r", type=int, choices=[0, 90, 180, 270], default=0,
                         help="Rotate extracted pages by degrees (default: 0)")
    split_p.add_argument("--output", "-o", required=True, help="Destination PDF path")

    # Info command
    info_p = subparsers.add_parser("info", help="Inspect PDF page count and properties")
    info_p.add_argument("input", help="Source PDF file")

    args = parser.parse_args()

    if args.command == "info":
        get_pdf_info(args.input)
    elif args.command == "merge":
        try:
            count = merge_pdfs(args.files, args.output)
            print(f"[+] Merged {len(args.files)} files ({count} pages) into -> {args.output}")
        except Exception as e:
            print(f"[!] Merge failed: {e}", file=sys.stderr)
            sys.exit(1)
    elif args.command == "extract":
        try:
            count = split_pdf(args.input, args.output, args.pages, rotate_deg=args.rotate)
            print(f"[+] Extracted {count} pages into -> {args.output}")
        except Exception as e:
            print(f"[!] Extraction failed: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
