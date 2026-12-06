#!/usr/bin/env python3
"""
Universal CSV & Excel Cleaner, Deduplicator & Transformer
=========================================================
Industrial-grade tabular data cleaner for office workers, marketers, and developers:
- Deduplication across custom primary keys or full-row signatures
- Automated email and phone number standardization (E.164 & canonical)
- UTF-8-SIG BOM compatibility, semicolon delimiter detection & formula-injection defense
- Seamless cross-format conversion (CSV, TSV, Excel XLSX, JSON)

Keywords: csv cleaner, excel deduplication, data pipeline, office automation, lead list cleaner
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import pandas as pd
    HAS_PANDAS = True
except ImportError:
    HAS_PANDAS = False

_SIGNED_NUMERIC_RE = re.compile(r"^[+-]\d+(?:\.\d+)?$")


def _detect_delimiter(file_path: Path) -> str:
    """Detect tab, semicolon, or comma delimiter from file header/sample."""
    if file_path.suffix.lower() == ".tsv":
        return "\t"
    with open(file_path, "r", encoding="utf-8-sig", errors="replace") as f:
        sample = f.read(4096)
    counts = {sep: sample.count(sep) for sep in ("\t", ";", ",")}
    best = max(counts, key=lambda sep: counts[sep])
    return best if counts[best] > 0 else ","


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize formula injection while preserving genuine signed numbers like +15551234567."""
    s = "" if value is None else str(value)
    if not s:
        return s
    if s[0] in ("=", "@", "\t", "\r"):
        return f"'{s}"
    if s[0] in ("+", "-") and not _SIGNED_NUMERIC_RE.match(s):
        return f"'{s}"
    return s


def normalize_email(val: Any) -> str:
    """Normalize and sanitize email string."""
    if not val or not isinstance(val, str):
        return ""
    cleaned = val.strip().lower()
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", cleaned):
        return cleaned
    return cleaned


def normalize_phone(val: Any) -> str:
    """Standardize phone numbers to digits only, with leading + if international."""
    if not val:
        return ""
    s = str(val).strip()
    has_plus = s.startswith("+")
    digits = re.sub(r"\D", "", s)
    if not digits:
        return ""
    return f"+{digits}" if has_plus else digits


def process_tabular_file(
    input_path: str,
    output_path: Optional[str] = None,
    dedup_cols: Optional[List[str]] = None,
    clean_emails: Optional[List[str]] = None,
    clean_phones: Optional[List[str]] = None,
    drop_empty_cols: Optional[List[str]] = None,
    export_format: str = "csv",
    sanitize_formulas: bool = True,
    excel_bom: bool = False,
) -> Dict[str, Any]:
    """Load, clean, deduplicate and transform tabular data."""
    inp = Path(input_path)
    if not inp.exists():
        raise FileNotFoundError(f"File not found: {input_path}")

    detected_sep = ","
    if inp.suffix.lower() in (".xlsx", ".xls"):
        if not HAS_PANDAS:
            raise ImportError("pandas and openpyxl are required to process Excel files.")
        df = pd.read_excel(inp, dtype=str)
        rows = df.fillna("").to_dict(orient="records")
        fieldnames = [str(c) for c in df.columns]
    else:
        detected_sep = _detect_delimiter(inp)
        with open(inp, "r", encoding="utf-8-sig", errors="replace") as f:
            reader = csv.DictReader(f, delimiter=detected_sep)
            fieldnames = [c for c in (reader.fieldnames or []) if c is not None]
            rows = list(reader)

    initial_count = len(rows)
    for row in rows:
        for k in fieldnames:
            val = row.get(k)
            row[k] = "" if val is None or str(val).lower() == "nan" else str(val).strip()

    if clean_emails:
        for c in clean_emails:
            if c in fieldnames:
                for row in rows:
                    row[c] = normalize_email(row[c])

    if clean_phones:
        for c in clean_phones:
            if c in fieldnames:
                for row in rows:
                    row[c] = normalize_phone(row[c])

    dropped_empty = 0
    if drop_empty_cols:
        filtered_rows = []
        active_req = [c for c in drop_empty_cols if c in fieldnames]
        for row in rows:
            if all((row.get(c) or "").strip() not in ("", "nan") for c in active_req):
                filtered_rows.append(row)
            else:
                dropped_empty += 1
        rows = filtered_rows

    seen = set()
    deduped = []
    key_cols = [c for c in dedup_cols if c in fieldnames] if dedup_cols else fieldnames
    for row in rows:
        key = tuple(row.get(c, "") for c in key_cols)
        if key not in seen:
            seen.add(key)
            deduped.append(row)

    duplicates_removed = len(rows) - len(deduped)
    rows = deduped
    final_count = len(rows)

    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        fmt = export_format.lower()
        if fmt == "json" or out.suffix.lower() == ".json":
            with open(out, "w", encoding="utf-8") as f:
                json.dump(rows, f, indent=2, ensure_ascii=False)
        elif fmt in ("xlsx", "excel") or out.suffix.lower() == ".xlsx":
            if not HAS_PANDAS:
                raise ImportError("pandas and openpyxl are required to export Excel files.")
            pd.DataFrame(rows, columns=fieldnames).to_excel(out, index=False)
        else:
            out_encoding = "utf-8-sig" if excel_bom else "utf-8"
            export_rows = (
                [{k: sanitize_csv_cell(v) for k, v in r.items()} for r in rows]
                if sanitize_formulas
                else rows
            )
            with open(out, "w", newline="", encoding=out_encoding) as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(export_rows)

    return {
        "input_file": str(inp),
        "delimiter_detected": detected_sep,
        "initial_rows": initial_count,
        "duplicates_removed": duplicates_removed,
        "empty_rows_dropped": dropped_empty,
        "final_rows": final_count,
        "columns": fieldnames,
        "output_file": str(output_path) if output_path else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Universal CSV & Excel Cleaner, Deduplicator & Transformer"
    )
    parser.add_argument("input", help="Path to input CSV, TSV or XLSX file")
    parser.add_argument("--output", "-o", default=None, help="Path to save cleaned output file")
    parser.add_argument("--dedup", "-d", nargs="+", default=None, help="Columns to check for duplicates")
    parser.add_argument("--clean-email", nargs="+", default=None, help="Email column name(s) to normalize")
    parser.add_argument("--clean-phone", nargs="+", default=None, help="Phone column name(s) to normalize")
    parser.add_argument("--drop-empty", nargs="+", default=None, help="Drop rows where column(s) are empty")
    parser.add_argument("--format", "-f", choices=["csv", "xlsx", "json"], default="csv", help="Output format")
    parser.add_argument("--excel-bom", action="store_true", help="Write UTF-8 BOM for Arabic Windows Excel")
    parser.add_argument("--json", action="store_true", help="Print operation summary in JSON")

    args = parser.parse_args()

    try:
        summary = process_tabular_file(
            input_path=args.input,
            output_path=args.output,
            dedup_cols=args.dedup,
            clean_emails=args.clean_email,
            clean_phones=args.clean_phone,
            drop_empty_cols=args.drop_empty,
            export_format=args.format,
            excel_bom=args.excel_bom,
        )
    except Exception as e:
        print(f"[!] Processing error: {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(summary, indent=2))
        return

    print("\n=== Data Cleansing & Transformation Report ===")
    print(f"  Input File         : {summary['input_file']}")
    print(f"  Initial Rows       : {summary['initial_rows']:,}")
    print(f"  Duplicates Removed : {summary['duplicates_removed']:,}")
    print(f"  Empty Rows Dropped : {summary['empty_rows_dropped']:,}")
    print(f"  Final Clean Rows   : {summary['final_rows']:,}")
    print(
        f"  Columns ({len(summary['columns'])})   : "
        f"{', '.join(summary['columns'][:8])}{'...' if len(summary['columns']) > 8 else ''}"
    )
    if summary["output_file"]:
        print(f"  [+] Saved Clean Data -> {summary['output_file']}")
    else:
        print("  [i] Dry-run completed (No output file specified).")


if __name__ == "__main__":
    main()
