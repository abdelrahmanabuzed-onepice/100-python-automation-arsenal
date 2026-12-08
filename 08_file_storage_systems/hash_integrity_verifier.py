#!/usr/bin/env python3
"""
Directory Cryptographic Hash Manifest & Integrity Verifier
==========================================================
Creates cryptographic baselines and detects unauthorized modifications, bit rot, or tampering:
- Supports SHA-256, SHA-512, SHA-384, and MD5 algorithms
- Skips symlinks and Windows NTFS reparse points safely
- Optional HMAC-SHA256 manifest signing to detect manifest tampering itself
- Glob exclusions (--exclude), unreadable file tracking, pure --json & --out reports

Keywords: hash manifest, integrity verifier, sha256 checksum, file tampering, hmac verification
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

ALLOWED_ALGORITHMS = frozenset({"sha256", "sha512", "sha384", "sha1", "md5"})
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


def _redact_public_ips(text: str) -> str:
    if not text:
        return text

    def _sub(match: re.Match[str]) -> str:
        raw_ip = match.group(0)
        try:
            addr = ipaddress.ip_address(raw_ip)
            if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _LOCAL_IPV4_NETS):
                return raw_ip
        except ValueError:
            return raw_ip
        return "[REDACTED-IP]"

    return _IPV4_RE.sub(_sub, text)


def _is_reparse_or_symlink(path: Path) -> bool:
    import stat
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & 0x400:
            tag = getattr(st, "st_reparse_tag", 0)
            return tag in (0, 0xA0000003, 0xA000000C)
        return False
    except OSError:
        return True


def _matches_exclude(rel_path: str, excludes: Iterable[str]) -> bool:
    norm = rel_path.replace("\\", "/")
    base = norm.rsplit("/", 1)[-1]
    parts = norm.split("/")
    for pattern in excludes:
        pat = pattern.strip().replace("\\", "/")
        if not pat:
            continue
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(base, pat) or any(fnmatch.fnmatch(seg, pat) for seg in parts):
            return True
    return False


def compute_manifest_hmac(manifest_data: Dict[str, Any], secret_key: str) -> str:
    """Compute canonical HMAC-SHA256 signature over core manifest fields."""
    if not secret_key:
        raise ValueError("HMAC secret key cannot be empty")
    canonical_payload = json.dumps(
        {
            "algorithm": str(manifest_data.get("algorithm", "")).upper(),
            "total_files": int(manifest_data.get("total_files", 0)),
            "total_bytes": int(manifest_data.get("total_bytes", 0)),
            "files": manifest_data.get("files") or {},
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), canonical_payload, hashlib.sha256).hexdigest()


def verify_manifest_hmac(manifest_data: Dict[str, Any], secret_key: str) -> bool:
    """Verify manifest HMAC-SHA256 signature in constant time."""
    expected_sig = str(manifest_data.get("hmac_sha256") or "").strip().lower()
    if not expected_sig or not secret_key:
        return False
    computed = compute_manifest_hmac(manifest_data, secret_key).lower()
    return hmac.compare_digest(computed, expected_sig)


def hash_file_worker(file_path: Path, rel_path: str, algorithm: str = "sha256") -> Tuple[str, str, int, Optional[str]]:
    """Compute digest and byte length of a single regular file."""
    alg = algorithm.strip().lower()
    if alg not in ALLOWED_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    hasher = hashlib.new(alg)
    try:
        sz = file_path.stat().st_size
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return rel_path, hasher.hexdigest(), sz, None
    except Exception as exc:
        return rel_path, "", 0, type(exc).__name__


def generate_manifest(
    target_dir: str,
    algorithm: str = "sha256",
    threads: int = 8,
    ignore_files: Optional[Iterable[str]] = None,
    exclude_patterns: Optional[Iterable[str]] = None,
    hmac_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a directory cryptographic hash manifest safely (excluding symlinks/reparse points)."""
    alg = algorithm.strip().lower()
    if alg not in ALLOWED_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    root = Path(target_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target directory not found: {target_dir}")

    ignored = {f.replace("\\", "/") for f in (ignore_files or []) if f}
    excludes = [p for p in (exclude_patterns or []) if p]
    safe_threads = max(1, min(int(threads), 32))

    file_tasks: List[Tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dir_p = Path(dirpath)
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            dp = dir_p / d
            if _is_reparse_or_symlink(dp):
                continue
            rel_d = str(dp.relative_to(root)).replace("\\", "/")
            if _matches_exclude(rel_d, excludes):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            full_path = dir_p / fname
            if _is_reparse_or_symlink(full_path):
                continue
            rel = str(full_path.relative_to(root)).replace("\\", "/")
            if rel in ignored or _matches_exclude(rel, excludes):
                continue
            file_tasks.append((full_path, rel))

    manifest_entries: Dict[str, Dict[str, Any]] = {}
    unreadable_files: List[Dict[str, str]] = []
    total_bytes = 0

    if file_tasks:
        with ThreadPoolExecutor(max_workers=min(safe_threads, len(file_tasks))) as executor:
            futures = {executor.submit(hash_file_worker, fp, rel, alg): rel for fp, rel in file_tasks}
            for future in as_completed(futures):
                rel_path, digest, sz, err = future.result()
                if digest and err is None:
                    manifest_entries[rel_path] = {"hash": digest, "size_bytes": sz}
                    total_bytes += sz
                else:
                    unreadable_files.append({"file": _redact_public_ips(rel_path), "error": err or "ReadError"})

    ordered_files = {k: manifest_entries[k] for k in sorted(manifest_entries)}
    manifest: Dict[str, Any] = {
        "root": _redact_public_ips(str(root)),
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": alg.upper(),
        "total_files": len(ordered_files),
        "total_bytes": total_bytes,
        "unreadable_count": len(unreadable_files),
        "unreadable": sorted(unreadable_files, key=lambda x: x["file"]),
        "files": ordered_files,
    }
    if hmac_key:
        manifest["hmac_sha256"] = compute_manifest_hmac(manifest, hmac_key)
    return manifest


def verify_manifest(
    target_dir: str,
    manifest_data: Dict[str, Any],
    threads: int = 8,
    ignore_files: Optional[List[str]] = None,
    exclude_patterns: Optional[Iterable[str]] = None,
    hmac_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Compare target directory against a manifest, validating HMAC signature if requested or present."""
    root = Path(target_dir).resolve()
    algorithm = str(manifest_data.get("algorithm", "SHA256")).lower()
    expected_files = manifest_data.get("files") or {}
    ignored = {f.replace("\\", "/") for f in (ignore_files or []) if f}
    excludes = [p for p in (exclude_patterns or []) if p]

    hmac_valid: Optional[bool] = None
    if hmac_key:
        hmac_valid = verify_manifest_hmac(manifest_data, hmac_key)
    elif manifest_data.get("hmac_sha256"):
        hmac_valid = None  # Signed manifest provided without verification key

    current_manifest = generate_manifest(
        str(root),
        algorithm=algorithm,
        threads=threads,
        ignore_files=ignored,
        exclude_patterns=excludes,
    )
    current_files = current_manifest["files"]
    unreadable = current_manifest.get("unreadable", [])

    matched: List[str] = []
    modified: List[Dict[str, str]] = []
    missing: List[str] = []
    new_files: List[str] = []

    for rel_path, exp_info in sorted(expected_files.items()):
        if rel_path in ignored or _matches_exclude(rel_path, excludes):
            continue
        if rel_path not in current_files:
            missing.append(_redact_public_ips(rel_path))
        else:
            cur_hash = current_files[rel_path]["hash"]
            if cur_hash == exp_info["hash"]:
                matched.append(_redact_public_ips(rel_path))
            else:
                modified.append(
                    {
                        "file": _redact_public_ips(rel_path),
                        "expected_hash": exp_info["hash"],
                        "actual_hash": cur_hash,
                    }
                )

    for rel_path in sorted(current_files.keys()):
        if rel_path not in expected_files and rel_path not in ignored and not _matches_exclude(rel_path, excludes):
            new_files.append(_redact_public_ips(rel_path))

    is_clean = (
        len(modified) == 0
        and len(missing) == 0
        and len(new_files) == 0
        and len(unreadable) == 0
        and (hmac_valid is not False)
    )

    return {
        "verified_clean": is_clean,
        "hmac_valid": hmac_valid,
        "total_expected": len(expected_files),
        "matched_count": len(matched),
        "modified_count": len(modified),
        "missing_count": len(missing),
        "new_count": len(new_files),
        "unreadable_count": len(unreadable),
        "modified": modified,
        "missing": missing,
        "new_files": new_files,
        "unreadable": unreadable,
    }


def _resolve_relative_manifest(target_dir: str, manifest_path: str) -> Optional[str]:
    try:
        m_path = Path(manifest_path).resolve()
        r_path = Path(target_dir).resolve()
        if m_path.is_relative_to(r_path):
            return str(m_path.relative_to(r_path)).replace("\\", "/")
    except Exception:
        return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Directory Cryptographic Hash Manifest & Integrity Verifier"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen_p = subparsers.add_parser("generate", help="Create directory hash manifest")
    gen_p.add_argument("path", help="Target directory to hash")
    gen_p.add_argument(
        "--algorithm", "-a", choices=["sha256", "sha512", "sha384", "md5"], default="sha256",
        help="Hash algorithm (default: sha256)",
    )
    gen_p.add_argument("--output", "-o", required=True, help="Path to save manifest JSON")
    gen_p.add_argument("--threads", "-t", type=int, default=8, help="Hashing threads (1-32, default: 8)")
    gen_p.add_argument("--exclude", action="append", default=[], help="Glob pattern to exclude (repeatable)")
    gen_p.add_argument("--hmac-key", default=None, help="Optional HMAC-SHA256 secret key to sign manifest")
    gen_p.add_argument("--hmac-env", default=None, help="Env var name containing HMAC secret key")
    gen_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON summary only")

    ver_p = subparsers.add_parser("verify", help="Verify directory against manifest")
    ver_p.add_argument("path", help="Target directory to verify")
    ver_p.add_argument("--manifest", "-m", required=True, help="Path to reference manifest JSON")
    ver_p.add_argument("--threads", "-t", type=int, default=8, help="Hashing threads (1-32, default: 8)")
    ver_p.add_argument("--exclude", action="append", default=[], help="Glob pattern to exclude (repeatable)")
    ver_p.add_argument("--hmac-key", default=None, help="HMAC-SHA256 secret key to validate signed manifest")
    ver_p.add_argument("--hmac-env", default=None, help="Env var name containing HMAC secret key")
    ver_p.add_argument("--out", default=None, help="Optional file path to save verification report JSON")
    ver_p.add_argument("--json", action="store_true", dest="as_json", help="Output verification report JSON only")

    args = parser.parse_args()
    hmac_secret = args.hmac_key or (os.environ.get(args.hmac_env) if args.hmac_env else None)

    if args.command == "generate":
        rel_out = _resolve_relative_manifest(args.path, args.output)
        manifest = generate_manifest(
            args.path,
            algorithm=args.algorithm,
            threads=args.threads,
            ignore_files=[rel_out] if rel_out else None,
            exclude_patterns=args.exclude,
            hmac_key=hmac_secret,
        )
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        if args.as_json:
            print(json.dumps(manifest, indent=2))
        else:
            print(f"[*] Generated {manifest['algorithm']} manifest for '{manifest['root']}'")
            print(f"[+] Hashed {manifest['total_files']} files ({manifest['total_bytes']:,} bytes).")
            if manifest.get("hmac_sha256"):
                print("[+] Signed manifest with HMAC-SHA256.")
            print(f"[+] Saved manifest -> {args.output}")
        return 0

    try:
        data = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    except Exception as exc:
        err_payload = {"error": f"Failed to load manifest file: {exc}", "verified_clean": False}
        if args.as_json:
            print(json.dumps(err_payload, indent=2))
        else:
            print(f"[!] {err_payload['error']}", file=sys.stderr)
        return 1

    manifest_rel = _resolve_relative_manifest(args.path, args.manifest)
    report = verify_manifest(
        args.path,
        data,
        threads=args.threads,
        ignore_files=[manifest_rel] if manifest_rel else None,
        exclude_patterns=args.exclude,
        hmac_key=hmac_secret,
    )

    if args.out:
        out_r = Path(args.out)
        out_r.parent.mkdir(parents=True, exist_ok=True)
        out_r.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if args.as_json:
        print(json.dumps(report, indent=2))
        return 0 if report["verified_clean"] else 1

    print("\n=== Integrity Verification Report ===")
    print(f"  Status         : {'[PASSED] 100% Match' if report['verified_clean'] else '[FAILED] Discrepancies Found'}")
    if report["hmac_valid"] is not None:
        print(f"  HMAC Signature : {'VALID' if report['hmac_valid'] else 'INVALID / TAMPERED'}")
    print(f"  Matched Files  : {report['matched_count']} / {report['total_expected']}")
    print(f"  Modified       : {report['modified_count']}")
    print(f"  Missing        : {report['missing_count']}")
    print(f"  New (Untracked): {report['new_count']}")
    print(f"  Unreadable     : {report['unreadable_count']}")

    if report["modified"]:
        print("\n  Modified Files (Tampered/Corrupt):")
        for m in report["modified"]:
            print(f"    - {m['file']}")
    if report["missing"]:
        print("\n  Missing Files:")
        for m in report["missing"]:
            print(f"    - {m}")
    if report["new_files"]:
        print("\n  New Untracked Files:")
        for n in report["new_files"]:
            print(f"    - {n}")
    if report["unreadable"]:
        print("\n  Unreadable Files:")
        for u in report["unreadable"]:
            print(f"    - {u['file']} ({u['error']})")

    return 0 if report["verified_clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
