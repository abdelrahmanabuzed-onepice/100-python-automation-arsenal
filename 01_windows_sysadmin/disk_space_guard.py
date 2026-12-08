#!/usr/bin/env python3
"""
Disk Space Guard & Clutter Analyzer
====================================
High-speed storage analyzer for Windows & cross-platform:
- Skips symlinks and Windows NTFS reparse points/junctions cleanly
- Finds top N space-hog files & extension breakdowns
- Three-stage duplicate detection (size -> 4KB header/footer pre-hash -> full SHA-256)
- Computes reclaimable duplicate space & deduplicated Windows Temp bloat

Keywords: disk cleaner, duplicate file finder, storage analyzer, sysadmin tools, windows disk cleanup
"""

import argparse
import hashlib
import json
import os
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink or NTFS junction/symlink (ignoring benign cloud-sync tags)."""
    import stat
    try:
        if os.path.islink(path):
            return True
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            tag = getattr(st, "st_reparse_tag", 0)
            return tag in (0, 0xA0000003, 0xA000000C)
        return False
    except FileNotFoundError:
        return False
    except OSError:
        return True


def format_bytes(size_bytes: int) -> str:
    """Format bytes into human-readable string (KB, MB, GB)."""
    val = float(size_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(val) < 1024.0:
            return f"{val:3.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} PB"


def compute_quick_signature(path: Path, sample_bytes: int = 4096) -> str:
    """Fast partial hash reading head + tail chunks before full SHA-256."""
    hasher = hashlib.sha256()
    try:
        sz = path.stat().st_size
        hasher.update(sz.to_bytes(8, "little", signed=False))
        with open(path, "rb") as f:
            head = f.read(sample_bytes)
            hasher.update(head)
            if sz > sample_bytes:
                f.seek(max(sample_bytes, sz - sample_bytes))
                hasher.update(f.read(sample_bytes))
        return hasher.hexdigest()
    except (PermissionError, OSError):
        return ""


def compute_file_hash(path: Path, chunk_size: int = 65536) -> str:
    """Compute full SHA-256 hash of a file efficiently."""
    hasher = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(chunk_size):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (PermissionError, OSError):
        return ""


def scan_storage(target_dir: str, top_n: int = 20, min_size_mb: float = 0.0) -> Dict[str, Any]:
    """Scan directory for largest files and extension distribution without traversing junctions."""
    raw_p = Path(target_dir)
    if _is_reparse_or_symlink(raw_p):
        raise ValueError(f"Refusing symlink or NTFS reparse root directory: {target_dir}")
    target_path = raw_p.resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Target directory does not exist: {target_dir}")
    if isinstance(top_n, bool):
        raise ValueError("top_n must be a positive integer.")
    if isinstance(min_size_mb, bool):
        raise ValueError("min_size_mb must be numeric.")

    safe_top = max(1, min(int(top_n), 500))
    total_bytes = 0
    file_count = 0
    dir_count = 0
    skipped_links = 0
    extension_sizes: Dict[str, int] = defaultdict(int)
    extension_counts: Dict[str, int] = defaultdict(int)
    files_list: List[Tuple[Path, int]] = []
    min_size_bytes = int(max(0.0, float(min_size_mb)) * 1024 * 1024)

    for root, dirs, files in os.walk(target_path, followlinks=False):
        root_p = Path(root)
        safe_dirs = []
        for d in dirs:
            dp = root_p / d
            if _is_reparse_or_symlink(dp):
                skipped_links += 1
            else:
                safe_dirs.append(d)
        dirs[:] = safe_dirs
        dir_count += len(dirs)

        for f in files:
            fp = root_p / f
            if _is_reparse_or_symlink(fp):
                skipped_links += 1
                continue
            try:
                sz = fp.stat().st_size
                total_bytes += sz
                file_count += 1
                ext = fp.suffix.lower() or "<no_ext>"
                extension_sizes[ext] += sz
                extension_counts[ext] += 1
                if sz >= min_size_bytes:
                    files_list.append((fp, sz))
            except (PermissionError, OSError):
                continue

    files_list.sort(key=lambda x: x[1], reverse=True)
    top_files = files_list[:safe_top]

    return {
        "target": str(target_path),
        "total_files": file_count,
        "total_dirs": dir_count,
        "skipped_links": skipped_links,
        "total_size_bytes": total_bytes,
        "total_size_human": format_bytes(total_bytes),
        "top_files": [(str(p), sz, format_bytes(sz)) for p, sz in top_files],
        "extensions": [
            (ext, extension_counts[ext], extension_sizes[ext], format_bytes(extension_sizes[ext]))
            for ext in sorted(extension_sizes, key=extension_sizes.get, reverse=True)[:10]  # type: ignore[arg-type]
        ],
    }


def _group_duplicates(target_dir: str, min_size_kb: int = 10) -> List[Tuple[str, int, List[str]]]:
    """Three-stage duplicate detector: exact size -> 4KB head/tail hash -> full SHA-256."""
    raw_p = Path(target_dir)
    if _is_reparse_or_symlink(raw_p):
        raise ValueError(f"Refusing symlink or NTFS reparse root directory: {target_dir}")
    target_path = raw_p.resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Target directory does not exist: {target_dir}")
    if isinstance(min_size_kb, bool):
        raise ValueError("min_size_kb must be an integer.")

    size_map: Dict[int, List[Path]] = defaultdict(list)
    min_size_bytes = max(0, int(min_size_kb)) * 1024

    for root, dirs, files in os.walk(target_path, followlinks=False):
        root_p = Path(root)
        dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(root_p / d)]
        for f in files:
            fp = root_p / f
            if _is_reparse_or_symlink(fp):
                continue
            try:
                sz = fp.stat().st_size
                if sz >= min_size_bytes:
                    size_map[sz].append(fp)
            except (PermissionError, OSError):
                continue

    groups: List[Tuple[str, int, List[str]]] = []
    for sz, path_list in size_map.items():
        if len(path_list) < 2:
            continue
        quick_map: Dict[str, List[Path]] = defaultdict(list)
        for p in path_list:
            q = compute_quick_signature(p)
            if q:
                quick_map[q].append(p)
        for q_list in quick_map.values():
            if len(q_list) < 2:
                continue
            full_map: Dict[str, List[Path]] = defaultdict(list)
            for p in q_list:
                h = compute_file_hash(p)
                if h:
                    full_map[h].append(p)
            for h, matches in full_map.items():
                if len(matches) > 1:
                    groups.append((h, sz, [str(m) for m in sorted(matches)]))

    groups.sort(key=lambda item: item[1] * (len(item[2]) - 1), reverse=True)
    return groups


def find_duplicates(target_dir: str, min_size_kb: int = 10) -> Dict[str, List[str]]:
    """Return duplicate sets keyed by '<hash_prefix> (<human_size>)' -> [paths]."""
    duplicates: Dict[str, List[str]] = {}
    for h, sz, paths in _group_duplicates(target_dir, min_size_kb=min_size_kb):
        duplicates[f"{h[:16]} ({format_bytes(sz)})"] = paths
    return duplicates


def find_duplicates_report(target_dir: str, min_size_kb: int = 10) -> Dict[str, Any]:
    """Return duplicate sets plus reclaimable wasted storage totals."""
    groups = _group_duplicates(target_dir, min_size_kb=min_size_kb)
    wasted_bytes = sum(sz * (len(paths) - 1) for _, sz, paths in groups)
    sets_dict = {f"{h[:16]} ({format_bytes(sz)})": paths for h, sz, paths in groups}
    return {
        "target": str(Path(target_dir).resolve()),
        "duplicate_groups": len(groups),
        "reclaimable_bytes": wasted_bytes,
        "reclaimable_human": format_bytes(wasted_bytes),
        "sets": sets_dict,
    }


def check_temp_bloat() -> Dict[str, Any]:
    """Scan unique Windows temp folders (deduplicated case-insensitively) for clutter."""
    candidates: List[str] = []
    if "TEMP" in os.environ:
        candidates.append(os.environ["TEMP"])
    if "LOCALAPPDATA" in os.environ:
        candidates.append(os.path.join(os.environ["LOCALAPPDATA"], "Temp"))
    if sys.platform == "win32":
        win_temp = r"C:\Windows\Temp"
        if os.path.exists(win_temp):
            candidates.append(win_temp)

    seen_norm: set[str] = set()
    unique_dirs: List[Path] = []
    for raw in candidates:
        resolved = os.path.realpath(raw)
        norm = os.path.normcase(resolved)
        if norm not in seen_norm and os.path.isdir(resolved):
            seen_norm.add(norm)
            unique_dirs.append(Path(resolved))

    results: List[Dict[str, Any]] = []
    for p in unique_dirs:
        count = 0
        sz = 0
        try:
            for root, dirs, files in os.walk(p, followlinks=False):
                root_p = Path(root)
                dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(root_p / d)]
                for f in files:
                    fp = root_p / f
                    if _is_reparse_or_symlink(fp):
                        continue
                    try:
                        sz += fp.stat().st_size
                        count += 1
                    except (PermissionError, OSError):
                        pass
        except Exception:
            pass
        results.append({
            "path": str(p),
            "file_count": count,
            "total_size": format_bytes(sz),
            "raw_bytes": sz,
        })
    return {"temp_locations": results}


def main():
    parser = argparse.ArgumentParser(
        description="Disk Space Guard - High speed storage analyzer and duplicate locator."
    )
    parser.add_argument("action", choices=["scan", "duplicates", "temp-bloat"],
                        help="Action: scan directory, find duplicates, or inspect temp clutter")
    parser.add_argument("--path", "-p", default=".",
                        help="Target folder path to analyze (default: current directory)")
    parser.add_argument("--top", "-t", type=int, default=15,
                        help="Number of largest files to display (default: 15)")
    parser.add_argument("--min-size-mb", type=float, default=0.0,
                        help="Filter minimum file size in MB for scan")
    parser.add_argument("--min-dup-kb", type=int, default=10,
                        help="Minimum file size in KB for duplicate scan (default: 10KB)")
    parser.add_argument("--out", type=str, default=None,
                        help="Write JSON output to file path")
    parser.add_argument("--json", action="store_true",
                        help="Output clean JSON")

    args = parser.parse_args()

    payload: Any
    if args.action == "scan":
        res = scan_storage(args.path, top_n=args.top, min_size_mb=args.min_size_mb)
        payload = res
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return

        print(f"\n[*] Disk Scan Results for: {res['target']}")
        print(f"[*] Total Files: {res['total_files']:,} | Dirs: {res['total_dirs']:,} | Size: {res['total_size_human']}")
        print("\n--- Top Extensions by Size ---")
        print(f"{'Extension':<15} | {'Count':<10} | {'Total Size':<15}")
        print("-" * 45)
        for ext, count, _, hum in res["extensions"]:
            print(f"{ext:<15} | {count:<10} | {hum:<15}")
        print(f"\n--- Top {len(res['top_files'])} Largest Files ---")
        for p, _, hum in res["top_files"]:
            print(f"[{hum:>10}]  {p}")

    elif args.action == "duplicates":
        if not args.json:
            print(f"[*] Scanning for duplicate files in '{args.path}' (min size: {args.min_dup_kb} KB)...")
        rep = find_duplicates_report(args.path, min_size_kb=args.min_dup_kb)
        payload = rep
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.json:
            print(json.dumps(rep, indent=2, ensure_ascii=False))
            return

        dups = rep["sets"]
        if not dups:
            print("[+] No duplicate files found.")
            return

        print(
            f"[!] Found {rep['duplicate_groups']} duplicate set(s) | "
            f"Reclaimable Space: {rep['reclaimable_human']}\n"
        )
        for signature, paths in dups.items():
            print(f"Duplicate Set: {signature}")
            for p in paths:
                print(f"  -> {p}")
            print()

    elif args.action == "temp-bloat":
        bloat = check_temp_bloat()
        payload = bloat
        if args.out:
            Path(args.out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.json:
            print(json.dumps(bloat, indent=2, ensure_ascii=False))
            return

        print("\n[*] System & User Temp Space Usage:")
        print(f"{'Path':<45} | {'Files':<10} | {'Size':<15}")
        print("-" * 75)
        for t in bloat["temp_locations"]:
            print(f"{t['path']:<45} | {t['file_count']:<10} | {t['total_size']:<15}")


if __name__ == "__main__":
    main()
