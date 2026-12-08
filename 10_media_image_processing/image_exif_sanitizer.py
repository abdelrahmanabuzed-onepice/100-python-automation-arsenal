#!/usr/bin/env python3
"""
Image EXIF, GPS IFD & PNG Chunk Privacy Sanitizer
=================================================
Audits and strips GPS geolocation coordinates, device signatures, and PNG text chunks:
- Correctly reads Pillow 9+/12+ nested GPSInfo & Exif IFDs via `exif.get_ifd(...)`
- Computes signed decimal GPS coordinates (`lat`, `lon`) for privacy auditing
- Inspects PNG tEXt/iTXt chunks (which often leak local file paths or prompts)
- Preserves visual orientation via `ImageOps.exif_transpose` before stripping EXIF
- Writes cleanly via atomic temp files (`--in-place`) and prunes nested output directories

Keywords: exif sanitizer, remove gps geotag, photo privacy, metadata stripper, osint defense
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from PIL import ExifTags, Image, ImageOps
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

SUPPORTED_EXTS = {".jpg", ".jpeg", ".png", ".tiff", ".webp"}
_DEVICE_TAGS = ("Make", "Model", "Software", "DateTime", "Artist", "HostComputer", "Copyright")


def _convert_to_degrees(value: Any) -> float:
    """Convert EXIF DMS rational triplet to decimal degrees."""
    try:
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])
        return round(d + (m / 60.0) + (s / 3600.0), 6)
    except Exception:
        return 0.0


def _extract_signed_coords(gps_raw: dict) -> Optional[Dict[str, float]]:
    if "GPSLatitude" not in gps_raw or "GPSLongitude" not in gps_raw:
        return None
    lat = _convert_to_degrees(gps_raw["GPSLatitude"])
    lon = _convert_to_degrees(gps_raw["GPSLongitude"])
    lat_ref = str(gps_raw.get("GPSLatitudeRef", "N")).upper().strip()
    lon_ref = str(gps_raw.get("GPSLongitudeRef", "E")).upper().strip()
    if lat_ref.startswith("S"):
        lat = -abs(lat)
    if lon_ref.startswith("W"):
        lon = -abs(lon)
    return {"lat": lat, "lon": lon}


def _is_reparse_or_symlink(path_val: Path) -> bool:
    import stat as _stat
    s = str(path_val)
    if os.path.islink(s):
        return True
    try:
        st = os.lstat(s)
    except OSError:
        return False
    if _stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        return getattr(st, "st_reparse_tag", 0) in (0, 0xA0000003, 0xA000000C)
    return False


def audit_image_exif(image_path: str) -> Dict[str, Any]:
    """Inspect image for EXIF, nested GPS/Exif IFDs, and PNG text chunks."""
    if not HAS_PIL:
        raise ImportError("pillow is required for EXIF processing.")
    if not isinstance(image_path, str) or not image_path.strip() or any(ord(c) < 32 or ord(c) == 127 for c in image_path):
        raise ValueError("Invalid image path.")

    p = Path(image_path)
    if _is_reparse_or_symlink(p):
        raise ValueError("Refusing symlink/reparse image path.")
    if not p.exists():
        raise FileNotFoundError(f"File not found: {image_path}")

    report: Dict[str, Any] = {
        "file": str(p),
        "has_exif": False,
        "has_gps": False,
        "gps_coordinates": None,
        "decimal_coords": None,
        "device_info": {},
        "png_text_chunks": {},
        "raw_tags": {},
    }

    try:
        with Image.open(p) as img:
            # 1. Inspect PNG/WebP info text chunks (e.g., tEXt/Software/Parameters)
            for k, v in (getattr(img, "info", {}) or {}).items():
                if isinstance(k, str) and isinstance(v, str) and v.strip():
                    report["png_text_chunks"][k] = v.strip()[:200]

            exif = img.getexif()
            if not exif:
                return report

            if len(exif) > 0:
                report["has_exif"] = True

            for tag_id, val in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag_name in ("GPSInfo", "ExifOffset"):
                    continue
                if tag_name in _DEVICE_TAGS:
                    report["device_info"][tag_name] = str(val).strip()
                else:
                    report["raw_tags"][tag_name] = str(val)[:80]

            # Read nested Exif sub-IFD (camera serials / DateTimeOriginal / lens)
            try:
                exif_ifd = exif.get_ifd(ExifTags.IFD.Exif)
                for tag_id, val in (exif_ifd or {}).items():
                    tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                    if tag_name in ("DateTimeOriginal", "CameraOwnerName", "BodySerialNumber", "LensModel"):
                        report["device_info"][tag_name] = str(val).strip()
            except Exception:
                pass

            # Read nested GPS IFD (Pillow 9+/12+ stores byte offset int on main IFD)
            try:
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
                if gps_ifd:
                    gps_data: Dict[str, str] = {}
                    gps_named_raw: Dict[str, Any] = {}
                    for t_sub, v_sub in gps_ifd.items():
                        sub_name = ExifTags.GPSTAGS.get(t_sub, str(t_sub))
                        gps_data[sub_name] = str(v_sub)
                        gps_named_raw[sub_name] = v_sub
                    if gps_data:
                        report["has_exif"] = True
                        report["has_gps"] = True
                        report["gps_coordinates"] = gps_data
                        report["decimal_coords"] = _extract_signed_coords(gps_named_raw)
            except Exception:
                pass

    except Exception as e:
        report["error"] = str(e)

    return report


def strip_image_exif(src_path: Path, dest_path: Path) -> bool:
    """Apply EXIF orientation visually, purge EXIF/GPS/PNG text metadata, and write atomically."""
    if not HAS_PIL:
        raise ImportError("pillow is required.")
    if _is_reparse_or_symlink(src_path) or _is_reparse_or_symlink(dest_path) or _is_reparse_or_symlink(dest_path.absolute().parent):
        return False

    try:
        with Image.open(src_path) as raw_img:
            oriented = ImageOps.exif_transpose(raw_img)
            dest_ext = dest_path.suffix.lower()
            if dest_ext in (".jpg", ".jpeg") and oriented.mode in ("RGBA", "P", "LA"):
                clean_img = Image.new("RGB", oriented.size, (255, 255, 255))
                if oriented.mode == "RGBA":
                    clean_img.paste(oriented, mask=oriented.split()[3])
                else:
                    clean_img.paste(oriented.convert("RGB"))
            else:
                clean_img = Image.new(oriented.mode, oriented.size)
                clean_img.paste(oriented)

            dest_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".strip_", suffix=dest_ext or ".png", dir=str(dest_path.parent))
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                save_kwargs: Dict[str, Any] = {}
                if dest_ext in (".jpg", ".jpeg"):
                    save_kwargs["quality"] = 95
                clean_img.save(tmp_path, **save_kwargs)
                os.replace(tmp_path, dest_path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
        return True
    except Exception:
        return False


def audit_directory(dir_path: Path) -> Dict[str, Any]:
    """Audit all supported images in a directory recursively."""
    reports: List[Dict[str, Any]] = []
    gps_exposed = 0
    metadata_found = 0
    for root, dirs, files in os.walk(dir_path):
        dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(Path(root) / d)]
        for fname in sorted(files):
            fp = Path(root) / fname
            if fp.suffix.lower() in SUPPORTED_EXTS and not _is_reparse_or_symlink(fp):
                rep = audit_image_exif(str(fp))
                reports.append(rep)
                if rep.get("has_gps"):
                    gps_exposed += 1
                if rep.get("has_exif") or rep.get("png_text_chunks"):
                    metadata_found += 1
    return {
        "directory": str(dir_path),
        "total_images": len(reports),
        "metadata_found": metadata_found,
        "gps_exposed": gps_exposed,
        "images": reports,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Image EXIF, GPS IFD & PNG Chunk Privacy Sanitizer"
    )
    parser.add_argument("action", choices=["audit", "strip"],
                        help="Action: 'audit' (view metadata & GPS) or 'strip' (purge metadata)")
    parser.add_argument("input", help="Image file or directory")
    parser.add_argument("--output", "-o", default=None,
                        help="Destination file or folder (or use --in-place)")
    parser.add_argument("--in-place", action="store_true",
                        help="Strip EXIF safely in-place via atomic replacement")
    parser.add_argument("--json", action="store_true",
                        help="Print clean JSON output")

    args = parser.parse_args()

    if not HAS_PIL:
        print("[!] Error: 'pillow' is required.", file=sys.stderr)
        sys.exit(1)

    inp = Path(args.input)

    if args.action == "audit":
        if inp.is_dir():
            summary = audit_directory(inp)
            if args.json:
                print(json.dumps(summary, indent=2, ensure_ascii=False))
                return
            print(
                f"\n=== Directory EXIF Audit ({summary['total_images']} images | "
                f"{summary['metadata_found']} w/ metadata | {summary['gps_exposed']} w/ GPS) ==="
            )
            return

        info = audit_image_exif(str(inp))
        if args.json:
            print(json.dumps(info, indent=2, ensure_ascii=False))
            return

        print(f"\n=== EXIF Privacy Audit: {inp.name} ===")
        print(f"  EXIF Detected     : {info['has_exif']}")
        if info["device_info"]:
            print("  Device Footprints :")
            for k, v in info["device_info"].items():
                print(f"    - {k:<15}: {v}")
        if info["decimal_coords"]:
            print(f"  [!] GPS Coords    : lat={info['decimal_coords']['lat']}, lon={info['decimal_coords']['lon']}")
        if info["png_text_chunks"]:
            print(f"  [!] PNG Chunks    : {list(info['png_text_chunks'].keys())}")
        if not info["has_exif"] and not info["png_text_chunks"]:
            print("  [+] Clean! No metadata found.")

    elif args.action == "strip":
        dest = inp if args.in_place else (Path(args.output) if args.output else None)
        if dest is None:
            print("[!] Error: '--output' (or '--in-place') is required for strip action.", file=sys.stderr)
            sys.exit(1)

        if inp.is_file():
            ok = strip_image_exif(inp, dest)
            if args.json:
                print(json.dumps({"stripped": ok, "output": str(dest)}, indent=2, ensure_ascii=False))
                if not ok:
                    sys.exit(1)
                return
            if ok:
                print(f"[+] Successfully purged EXIF metadata -> {dest}")
            else:
                print("[!] Error stripping metadata.", file=sys.stderr)
                sys.exit(1)
        else:
            dest_real = os.path.realpath(dest)
            count = 0
            for root, dirs, files in os.walk(inp):
                dirs[:] = [d for d in dirs if os.path.realpath(os.path.join(root, d)) != dest_real]
                for f in files:
                    fp = Path(root) / f
                    if fp.suffix.lower() in SUPPORTED_EXTS:
                        rel = fp.relative_to(inp)
                        target = dest / rel
                        if strip_image_exif(fp, target):
                            count += 1
            if args.json:
                print(json.dumps({"stripped_count": count, "output": str(dest)}, indent=2, ensure_ascii=False))
            else:
                print(f"[+] Batch sanitized {count} images into -> {dest}")


if __name__ == "__main__":
    main()
