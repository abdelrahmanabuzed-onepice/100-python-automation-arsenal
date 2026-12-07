"""Zero-network unit tests for 100-python-automation-arsenal."""

import os
import py_compile
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_all_python_files_compile_cleanly():
    py_files = [p for p in ROOT.rglob("*.py") if "tests" not in p.parts]
    assert len(py_files) >= 20
    for py_file in py_files:
        py_compile.compile(str(py_file), doraise=True)


def test_arsenal_cli_list_and_search():
    res_list = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "list"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert res_list.returncode == 0
    assert "Tools" in res_list.stdout or "Arsenal" in res_list.stdout or len(res_list.stdout.strip()) > 50

    res_search = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "search", "pdf"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert res_search.returncode == 0
    assert "pdf" in res_search.stdout.lower()


def test_arsenal_cli_handles_cp1252_console():
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"
    res = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "list"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert res.returncode == 0, res.stderr
    assert "01_windows_sysadmin" in res.stdout


def test_arsenal_test_all_health_gate():
    res = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "test-all"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=45,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "20 Passed, 0 Failed" in res.stdout or "20 Passed" in res.stdout


def test_arsenal_cli_help_and_json_output():
    import json

    res_help = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res_help.returncode == 0
    assert "arsenal.py" in res_help.stdout

    res_json = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "list", "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res_json.returncode == 0
    tools = json.loads(res_json.stdout)
    assert len(tools) == 20
    assert all((ROOT / t["file"]).exists() for t in tools)

    res_search = subprocess.run(
        [sys.executable, str(ROOT / "arsenal.py"), "search", "hash", "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res_search.returncode == 0
    found = json.loads(res_search.stdout)
    assert any("hash_integrity_verifier" in t["file"] for t in found)


def test_find_tool_exact_match_priority_and_registry_uniqueness():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import arsenal

    ids = [t["id"] for t in arsenal.TOOLS_REGISTRY]
    assert len(ids) == len(set(ids))
    assert arsenal.find_tool("1")["id"] == "1"
    assert arsenal.find_tool("hash_integrity_verifier")["id"] == "15"
    assert arsenal.find_tool("") is None
    assert arsenal.find_tool("nonexistent_tool_xyz") is None


def test_hash_integrity_verifier_detects_tamper_and_rejects_bad_alg(tmp_path):
    import importlib.util
    import pytest

    mod_path = ROOT / "08_file_storage_systems" / "hash_integrity_verifier.py"
    spec = importlib.util.spec_from_file_location("hash_integrity_verifier", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    f1.write_text("alpha", encoding="utf-8")
    f2.write_text("beta", encoding="utf-8")

    manifest = mod.generate_manifest(str(tmp_path), algorithm="sha256", threads=2)
    assert manifest["total_files"] == 2
    assert mod.verify_manifest(str(tmp_path), manifest)["verified_clean"] is True

    f1.write_text("tampered", encoding="utf-8")
    f2.unlink()
    (tmp_path / "c.txt").write_text("new", encoding="utf-8")
    report = mod.verify_manifest(str(tmp_path), manifest)
    assert report["verified_clean"] is False
    assert report["modified_count"] == 1
    assert report["missing_count"] == 1
    assert report["new_count"] == 1

    with pytest.raises(ValueError):
        mod.generate_manifest(str(tmp_path), algorithm="pbkdf2_hmac")


def test_env_config_vault_detects_modern_api_leaks_and_masks_cleanly(tmp_path):
    import importlib.util

    mod_path = ROOT / "09_developer_productivity" / "env_config_generator_vault.py"
    spec = importlib.util.spec_from_file_location("env_config_generator_vault", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    (tmp_path / "leaky.py").write_text(
        'KEY = "AQ.FakeSampleToken1234567890ABCDEF"\nHF = "hf_FakeSampleToken1234567890ABCD"\n',
        encoding="utf-8",
    )
    (tmp_path / "img.png").write_bytes(b"\x89PNG\r\n\x1a\nAQ.FakeBinaryToken1234567890ABCDEF")

    findings = mod.audit_for_secret_leaks(str(tmp_path))
    assert len(findings) == 2
    assert all(f["file"] == "leaky.py" for f in findings)
    assert all("FakeSample" not in f["preview"] and "ABCDEF" not in f["preview"] for f in findings)


def test_json_schema_validator_rejects_bool_as_number(tmp_path):
    import importlib.util

    mod_path = ROOT / "04_data_office_automation" / "json_schema_validator_formatter.py"
    spec = importlib.util.spec_from_file_location("json_schema_validator_formatter", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    schema = {"__required__": ["count"], "count": "number", "meta": "object"}
    errs = mod.validate_schema({"count": True, "meta": [1, 2]}, schema)
    assert len(errs) == 2
    assert mod.validate_schema({"count": 5, "meta": {"ok": True}}, schema) == []



def test_cli_info_subcommand_json():
    import json
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    res = subprocess.run(
        [sys.executable, str(root / "arsenal.py"), "--json", "info", "1"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert res.returncode == 0
    data = json.loads(res.stdout)
    assert data["id"] == "1"
    assert data["exists"] is True


def test_smtp_deliverability_checker_policy_audit_and_redaction(monkeypatch):
    import importlib.util

    mod_path = ROOT / "03_network_protocols" / "smtp_deliverability_checker.py"
    spec = importlib.util.spec_from_file_location("smtp_deliverability_checker", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def fake_txt(qname: str):
        if qname.startswith("_dmarc."):
            return ["v=DMARC1; p=none; rua=mailto:sec@example.org"]
        return ["v=spf1 ip4:93.184.216.34 +all"]

    monkeypatch.setattr(mod, "query_txt_record", fake_txt)
    monkeypatch.setattr(mod, "get_mx_hosts", lambda d: [(10, f"mx.{d}")])
    rep = mod.verify_email_deliverability("user@example.org", check_mailbox=False)

    sec = rep["security"]
    assert sec["spf_policy"] == "+all"
    assert sec["spf_status"] == "critical"
    assert sec["dmarc_policy"] == "none"
    assert sec["dmarc_status"] == "weak"
    assert "93.184.216.34" not in sec["spf_record"]
    assert "[REDACTED-IP]" in sec["spf_record"]
    assert rep["deliverability_score"] == 60


def test_subdomain_dns_enum_filters_wildcards_and_redacts_public_ips(monkeypatch):
    import importlib.util

    mod_path = ROOT / "02_cybersecurity_recon" / "subdomain_dns_enum.py"
    spec = importlib.util.spec_from_file_location("subdomain_dns_enum", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.normalize_domain("HTTPS://Example.COM:8443/path") == "example.com"

    def fake_resolve(sub: str, root_domain: str, resolver=None):
        fqdn = f"{sub}.{root_domain}"
        if sub.startswith("_wc-") or sub == "bogus":
            return {"subdomain": sub, "fqdn": fqdn, "ips": ["93.184.216.50"], "status": "ACTIVE"}
        if sub == "api":
            return {"subdomain": sub, "fqdn": fqdn, "ips": ["93.184.216.99"], "status": "ACTIVE"}
        if sub == "intranet":
            return {"subdomain": sub, "fqdn": fqdn, "ips": ["192.168.10.5"], "status": "ACTIVE"}
        return None

    monkeypatch.setattr(mod, "resolve_subdomain", fake_resolve)
    monkeypatch.setattr(
        mod,
        "query_root_dns_records",
        lambda d: {"A": [mod.redact_public_ips("93.184.216.99")], "AAAA": [], "MX": [], "TXT": [], "NS": [], "CAA": ["0 issue \"letsencrypt.org\""]},
    )

    report = mod.run_enumeration("https://Example.COM/", ["bogus", "api", "intranet", "missing"], threads=4, check_wildcard=True)
    assert report["wildcard_detected"] is True
    assert report["wildcard_filtered_count"] == 1
    assert [s["subdomain"] for s in report["subdomains"]] == ["api", "intranet"]
    assert report["subdomains"][0]["ips"] == ["[REDACTED-IP]"]
    assert report["subdomains"][1]["ips"] == ["192.168.10.5"]
    assert report["root_dns_records"]["A"] == ["[REDACTED-IP]"]
    assert report["root_dns_records"]["CAA"] == ["0 issue \"letsencrypt.org\""]


def test_port_vulnerability_scanner_single_socket_risk_and_redaction():
    import importlib.util
    import socket
    import threading

    mod_path = ROOT / "02_cybersecurity_recon" / "port_vulnerability_scanner.py"
    spec = importlib.util.spec_from_file_location("port_vulnerability_scanner", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Reversed range normalizes cleanly
    assert mod.parse_port_range("443-441") == [441, 442, 443]
    assert mod.classify_port_risk(6379)[0] == "CRITICAL"
    assert mod.classify_port_risk(3389)[0] == "HIGH"
    assert "127.0.0.1" == mod.redact_public_ips("127.0.0.1")
    assert "[REDACTED-IP]" == mod.redact_public_ips("93.184.216.34")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"220 mail.local ESMTP 93.184.216.34\r\n")

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        res = mod.run_port_scan("127.0.0.1", [port], concurrency=2, timeout=1.5)
        t.join(timeout=2.0)

    assert res["target_ip"] == "127.0.0.1"
    assert res["open_ports_count"] == 1
    entry = res["open_ports"][0]
    assert entry["port"] == port
    assert "93.184.216.34" not in entry["banner"]
    assert "[REDACTED-IP]" in entry["banner"]

    md = mod.export_markdown_report(res)
    assert f"| {port} |" in md
    assert "93.184.216.34" not in md


def test_http_latency_monitor_profiles_local_server_and_redacts():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import importlib.util
    import threading

    mod_path = ROOT / "03_network_protocols" / "http_latency_monitor.py"
    spec = importlib.util.spec_from_file_location("http_latency_monitor", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    bad = mod.profile_http_endpoint("")
    assert bad["error"] is not None

    assert "[REDACTED-IP]" in mod._redact_sensitive("http://u:Pass@93.184.216.34/a")
    assert "Pass" not in mod._redact_sensitive("http://u:Pass@93.184.216.34/a")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_port
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        res = mod.profile_http_endpoint(f"http://127.0.0.1:{port}/health?v=1", timeout=2.0)
    finally:
        t.join(timeout=2.0)
        srv.server_close()

    assert res["error"] is None
    assert res["status_code"] == 200
    assert res["security_headers"]["score"] == 40
    assert "content-security-policy" in res["security_headers"]["present"]
    assert "x-frame-options" in res["security_headers"]["present"]


def test_service_watchdog_circuit_breaker_and_validation(tmp_path, monkeypatch):
    import importlib.util
    import pytest

    mod_path = ROOT / "01_windows_sysadmin" / "service_watchdog.py"
    spec = importlib.util.spec_from_file_location("service_watchdog", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    with pytest.raises(ValueError):
        mod.validate_service_name("Spooler; net user")

    restarts = {"count": 0}
    monkeypatch.setattr(
        mod,
        "get_windows_service_status",
        lambda svc: {"service": svc, "exists": True, "state": "1  STOPPED", "pid": None},
    )

    def fake_restart(svc: str) -> bool:
        restarts["count"] += 1
        return False

    monkeypatch.setattr(mod, "restart_windows_service", fake_restart)
    log_file = tmp_path / "watchdog.log"
    stats = mod.run_watchdog(
        ["Spooler"],
        interval=0,
        auto_restart=True,
        log_path=str(log_file),
        max_checks=4,
        max_restarts_per_service=2,
    )
    assert stats["checks_done"] == 4
    assert restarts["count"] == 2  # circuit breaker stopped infinite restarts after 2 attempts
    assert "Circuit-breaker open" in log_file.read_text(encoding="utf-8")

    audit = mod.run_audit(["Spooler"], quiet=True)
    assert audit["summary"]["stopped_or_unhealthy"] == 1


def test_meta_seo_auditor_offline_html_jsonld_and_tabnabbing():
    import importlib.util

    mod_path = ROOT / "06_web_scraping_leads" / "meta_seo_auditor.py"
    spec = importlib.util.spec_from_file_location("meta_seo_auditor", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    good_html = """<!doctype html>
    <html lang="ar">
    <head>
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>منصة فحص الشبكات والأمن السيبراني الحديثة</title>
      <meta name="description" content="دليل متكامل لفحص المنافذ والشهادات الرقمية ورؤوس الأمان ومراقبة الأداء بدقة عالية للمهندسين.">
      <link rel="canonical" href="https://example.org/ar">
      <meta property="og:title" content="Security Suite">
      <meta property="og:image" content="https://example.org/cover.png">
      <script type="application/ld+json">{"@type": "SoftwareApplication", "name": "Suite"}</script>
    </head>
    <body>
      <h1>الأمن السيبراني</h1>
      <img src="a.png" alt="Logo">
      <a href="https://example.net" target="_blank" rel="noopener noreferrer">Ref</a>
    </body>
    </html>"""
    good = mod.audit_html_seo(good_html, source_label="https://93.184.216.34/ar")
    assert good["score"] == 100
    assert good["lang"] == "ar"
    assert good["has_viewport"] is True
    assert good["json_ld_types"] == ["SoftwareApplication"]
    assert good["unsafe_blank_links"] == 0
    assert good["url"] == "https://[REDACTED-IP]/ar"

    bad_html = '<html><body><a href="https://evil.test" target="_blank">Click</a><img src="x.png"></body></html>'
    bad = mod.audit_html_seo(bad_html)
    assert bad["unsafe_blank_links"] == 1
    assert bad["images"]["missing_alt"] == 1
    assert bad["score"] < 50


def test_pdf_metadata_scrubber_strips_info_and_detects_risky_keys(tmp_path):
    import importlib.util
    import pytest

    pypdf = pytest.importorskip("pypdf")
    mod_path = ROOT / "05_pdf_document_tools" / "pdf_metadata_scrubber.py"
    spec = importlib.util.spec_from_file_location("pdf_metadata_scrubber", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    src_pdf = tmp_path / "sensitive.pdf"
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=200, height=200)
    writer.add_metadata({"/Author": "Abdelrahman", "/Creator": "SecretTool", "/Producer": "TestSuite"})
    with open(src_pdf, "wb") as f:
        writer.write(f)

    before = mod.audit_pdf_metadata(str(src_pdf))
    assert before["metadata"]["Author"] == "Abdelrahman"
    assert before["metadata_count"] >= 3
    assert before["risk_flags"] == []

    # In-place scrub must succeed atomically and remove Author/Creator
    assert mod.scrub_pdf_metadata(str(src_pdf), str(src_pdf)) is True
    after = mod.audit_pdf_metadata(str(src_pdf))
    assert after["total_pages"] == 1
    assert "Author" not in after["metadata"]
    assert "Creator" not in after["metadata"]
    assert after["has_xmp_metadata"] is False


def test_image_exif_sanitizer_reads_nested_gps_ifd_and_strips_cleanly(tmp_path):
    import importlib.util
    import pytest

    PIL = pytest.importorskip("PIL")
    from PIL import ExifTags, Image, PngImagePlugin

    mod_path = ROOT / "10_media_image_processing" / "image_exif_sanitizer.py"
    spec = importlib.util.spec_from_file_location("image_exif_sanitizer", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Create JPEG with Make/Model and nested GPSInfo IFD
    jpg = tmp_path / "photo.jpg"
    img = Image.new("RGB", (32, 32), color=(40, 80, 120))
    exif = img.getexif()
    exif[ExifTags.Base.Make] = "TestPhone"
    exif[ExifTags.Base.Model] = "ModelX"
    exif[ExifTags.IFD.GPSInfo] = {
        ExifTags.GPS.GPSLatitudeRef: "N",
        ExifTags.GPS.GPSLatitude: (30.0, 2.0, 36.0),
        ExifTags.GPS.GPSLongitudeRef: "E",
        ExifTags.GPS.GPSLongitude: (31.0, 14.0, 9.0),
    }
    img.save(jpg, exif=exif.tobytes())

    audit = mod.audit_image_exif(str(jpg))
    assert audit["has_exif"] is True
    assert audit["has_gps"] is True
    assert "error" not in audit
    assert audit["device_info"]["Make"] == "TestPhone"
    assert audit["decimal_coords"]["lat"] == 30.043333

    # Atomic in-place EXIF purge
    assert mod.strip_image_exif(jpg, jpg) is True
    after_jpg = mod.audit_image_exif(str(jpg))
    assert after_jpg["has_exif"] is False
    assert after_jpg["has_gps"] is False

    # PNG tEXt chunk detection & purge
    png = tmp_path / "screen.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Software", r"C:\Users\Abdelrahman\SecretPath")
    Image.new("RGBA", (16, 16), color=(0, 0, 0, 255)).save(png, pnginfo=meta)
    png_audit = mod.audit_image_exif(str(png))
    assert "Software" in png_audit["png_text_chunks"]
    assert mod.strip_image_exif(png, png) is True
    assert mod.audit_image_exif(str(png))["png_text_chunks"] == {}


def test_disk_space_guard_duplicates_reclaimable_and_symlink_skip(tmp_path):
    import importlib.util

    mod_path = ROOT / "01_windows_sysadmin" / "disk_space_guard.py"
    spec = importlib.util.spec_from_file_location("disk_space_guard", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    payload = b"ABCD" * 512  # 2048 bytes
    (tmp_path / "copy1.bin").write_bytes(payload)
    (tmp_path / "copy2.bin").write_bytes(payload)
    # Different content, exact same size -> quick signature must keep it separate
    (tmp_path / "same_size_diff.bin").write_bytes(b"WXYZ" * 512)

    rep = mod.find_duplicates_report(str(tmp_path), min_size_kb=1)
    assert rep["duplicate_groups"] == 1
    assert rep["reclaimable_bytes"] == 2048
    sets = list(rep["sets"].values())
    assert len(sets[0]) == 2

    scan = mod.scan_storage(str(tmp_path), top_n=5)
    assert scan["total_files"] == 3
    assert scan["total_size_bytes"] == 2048 * 3


def test_git_repo_activity_analyzer_commits_categories_and_subdir(tmp_path):
    import importlib.util
    import subprocess

    mod_path = ROOT / "09_developer_productivity" / "git_repo_activity_analyzer.py"
    spec = importlib.util.spec_from_file_location("git_repo_activity_analyzer", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "sample_repo"
    sub = repo / "src"
    sub.mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Abdelrahman"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=repo, check=True, capture_output=True)

    f = sub / "app.py"
    f.write_text("print('v1')\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "feat: initial app"], cwd=repo, check=True, capture_output=True)

    f.write_text("print('v2')\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "fix: redact 93.184.216.34 leak"], cwd=repo, check=True, capture_output=True)

    # Calling from subdirectory should resolve top-level repo cleanly
    rep = mod.analyze_git_repo(str(sub), max_commits=10)
    assert rep["analyzed_commits"] == 2
    assert rep["unique_authors"] == 1
    assert rep["active_days"] == 1
    assert rep["commit_streak_days"] == 1
    assert rep["commit_types"]["feat"] == 1
    assert rep["commit_types"]["fix"] == 1
    assert rep["hotspots"][0]["file"] == "src/app.py"
    assert rep["hotspots"][0]["modifications"] == 2


def test_hash_integrity_verifier_hmac_excludes_and_clean_json(tmp_path):
    import importlib.util
    import json

    mod_path = ROOT / "08_file_storage_systems" / "hash_integrity_verifier.py"
    spec = importlib.util.spec_from_file_location("hash_integrity_verifier", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    root = tmp_path / "app"
    root.mkdir()
    (root / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (root / "debug.tmp").write_text("temp\n", encoding="utf-8")

    manifest_path = root / "manifest.json"
    out_report = tmp_path / "verify_report.json"

    # CLI generate inside target dir excluding *.tmp and signing with HMAC
    gen = subprocess.run(
        [
            sys.executable,
            str(mod_path),
            "generate",
            str(root),
            "--output",
            str(manifest_path),
            "--exclude",
            "*.tmp",
            "--hmac-key",
            "super-secret-signing-key",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert gen.returncode == 0
    gen_json = json.loads(gen.stdout)
    assert gen_json["total_files"] == 1
    assert "hmac_sha256" in gen_json

    ver_ok = subprocess.run(
        [
            sys.executable,
            str(mod_path),
            "verify",
            str(root),
            "--manifest",
            str(manifest_path),
            "--exclude",
            "*.tmp",
            "--hmac-key",
            "super-secret-signing-key",
            "--out",
            str(out_report),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert ver_ok.returncode == 0
    ver_json = json.loads(ver_ok.stdout)
    assert ver_json["verified_clean"] is True
    assert ver_json["hmac_valid"] is True
    assert out_report.is_file()

    # Tampering manifest signature or wrong HMAC key must fail
    tampered_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    tampered_data["total_bytes"] = 999999
    bad_sig = mod.verify_manifest(str(root), tampered_data, ignore_files=["manifest.json"], exclude_patterns=["*.tmp"], hmac_key="super-secret-signing-key")
    assert bad_sig["hmac_valid"] is False
    assert bad_sig["verified_clean"] is False

    # Modifying tracked file triggers modified alert
    (root / "main.py").write_text("print('tampered')\n", encoding="utf-8")
    mod_report = mod.verify_manifest(str(root), json.loads(manifest_path.read_text(encoding="utf-8")), ignore_files=["manifest.json"], exclude_patterns=["*.tmp"], hmac_key="super-secret-signing-key")
    assert mod_report["verified_clean"] is False
    assert mod_report["modified_count"] == 1


def test_csv_deduper_bom_semicolon_and_formula_safety(tmp_path):
    """Verify UTF-8 BOM stripping, semicolon delimiter support, and Excel formula neutralization."""
    import importlib.util

    mod_path = ROOT / "04_data_office_automation" / "csv_excel_deduper_transformer.py"
    spec = importlib.util.spec_from_file_location("csv_excel_deduper_transformer", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    src_csv = tmp_path / "bom_semi.csv"
    src_csv.write_bytes(
        (
            "email;phone;note\n"
            "  USER@ACME.TEST ; +1-555-234-5678 ; =CMD|'/C calc'!A0\n"
            "user@acme.test;+15552345678;dup\n"
        ).encode("utf-8-sig")
    )
    out_csv = tmp_path / "clean_out.csv"

    res = mod.process_tabular_file(
        input_path=str(src_csv),
        output_path=str(out_csv),
        dedup_cols=["email"],
        clean_emails=["email"],
        clean_phones=["phone"],
        excel_bom=True,
    )
    assert res["delimiter_detected"] == ";"
    assert res["columns"][0] == "email"
    assert res["duplicates_removed"] == 1
    assert res["final_rows"] == 1
    out_bytes = out_csv.read_bytes()
    assert out_bytes.startswith(b"\xef\xbb\xbf")
    out_text = out_bytes.decode("utf-8-sig")
    assert "+15552345678" in out_text
    assert "'=CMD|'/C calc'!A0" in out_text


def test_lead_extractor_mailto_classification_and_ip_scrubbing():
    """Verify mailto/entity email extraction, noreply exclusion, and IP/credential scrubbing."""
    import importlib.util

    mod_path = ROOT / "06_web_scraping_leads" / "lead_contact_extractor.py"
    spec = importlib.util.spec_from_file_location("lead_contact_extractor", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    html = (
        '<a href="mailto:Abdelrahman.Lead@acme.org?subject=Test">Lead</a>'
        '<p>Contact sales&#64;acme.org or noreply@acme.org</p>'
    )
    extracted = mod.extract_contacts_from_html(html)
    assert "abdelrahman.lead@acme.org" in extracted["personal_emails"]
    assert "sales@acme.org" in extracted["role_emails"]
    assert not any(e.startswith("noreply") for e in extracted["emails"])

    scrubbed = mod._sanitize_text("https://user:pw@203.0.113.8/p local 192.168.1.5")
    assert "pw" not in scrubbed
    assert "203.0.113.8" not in scrubbed
    assert "[REDACTED-SECRET]" in scrubbed
    assert "[REDACTED-IP]" in scrubbed
    assert "192.168.1.5" in scrubbed


def test_meta_seo_auditor_ssrf_guard_jsonld_graph_heading_skips_and_redaction(monkeypatch):
    """Verify SSRF internal URL blocking, JSON-LD @graph extraction, heading jumps, and modern scrubbing."""
    import importlib.util

    mod_path = ROOT / "06_web_scraping_leads" / "meta_seo_auditor.py"
    spec = importlib.util.spec_from_file_location("meta_seo_auditor_ext", mod_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    if mod.requests is not None:
        called = []
        monkeypatch.setattr(mod.requests, "get", lambda *a, **kw: called.append(a))
        for bad_url in ("http://127.0.0.1:8080/admin", "http://169.254.169.254/latest/meta-data/", "http://service.local/"):
            blocked = mod.audit_url_seo(bad_url)
            assert blocked["score"] == 0
            assert "ssrf" in blocked["warnings"][0].lower()
        assert called == []

    html_graph = """<!doctype html><html lang="en"><head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Abdelrahman Abouzed Security Portfolio Hub</title>
      <meta name="description" content="Open-source cybersecurity auditors, telemetry suites, and defensive developer automation utilities built in Python and .NET.">
      <link rel="canonical" href="https://example.org/">
      <meta property="og:title" content="Portfolio">
      <meta property="og:image" content="https://example.org/img.png">
      <script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Person"},{"@type":"SoftwareSourceCode"}]}</script>
    </head><body><h1>Main</h1><h3>Skipped Subsection</h3></body></html>"""

    res = mod.audit_html_seo(html_graph, source_label="https://ghp_1234567890abcdef1234@2001:db8::1/page")
    assert res["json_ld_types"] == ["Person", "SoftwareSourceCode"]
    assert res["headings"]["skipped_levels"] == ["h1->h3"]
    assert res["score"] == 95
    assert "ghp_1234567890abcdef1234" not in res["url"]
    assert "2001:db8::1" not in res["url"]

    scrubbed = mod._redact_sensitive(r"Bearer github_pat_1234567890abcdef1234 C:\Users\nuns\s.html C:\Users\Public\ok.html 10:12:45")
    assert "github_pat_1234567890abcdef1234" not in scrubbed
    assert r"C:\Users\[REDACTED-USER]\s.html" in scrubbed
    assert r"C:\Users\Public\ok.html" in scrubbed
    assert "10:12:45" in scrubbed


def test_smtp_rfc7208_dkim_crlf_port_scanner_v6_and_cname_takeover(monkeypatch):
    import importlib.util

    smtp_spec = importlib.util.spec_from_file_location("smtp_deliverability_checker_v2", ROOT / "03_network_protocols" / "smtp_deliverability_checker.py")
    smtp_mod = importlib.util.module_from_spec(smtp_spec)
    smtp_spec.loader.exec_module(smtp_mod)

    bad = smtp_mod.verify_email_deliverability("user@example.org\r\nRCPT TO:bad@x.com")
    assert "control characters" in bad["error"]

    def fake_txt_multi(qname: str):
        if qname == "example.org":
            return [
                "v=spf1 " + " ".join(f"include:s{i}.example.org" for i in range(11)) + " -all",
                "v=spf1 ~all",
            ]
        if qname == "_dmarc.example.org":
            return ["v=DMARC1; p=quarantine; pct=50"]
        if qname == "_mta-sts.example.org":
            return ["v=STSv1; id=20261206"]
        if qname == "rev._domainkey.example.org":
            return ["v=DKIM1; k=rsa; p="]
        return []

    monkeypatch.setattr(smtp_mod, "query_txt_record", fake_txt_multi)
    monkeypatch.setattr(smtp_mod, "get_mx_hosts", lambda d: [(10, "mx.example.org")])
    rep = smtp_mod.verify_email_deliverability("user@example.org", dkim_selectors=["rev"])
    sec = rep["security"]
    assert sec["spf_count"] == 2
    assert sec["spf_status"] == "critical"
    assert sec["spf_dns_lookups"] == 11
    assert any("Multiple SPF" in w for w in sec["spf_warnings"])
    assert any("10 DNS-lookup" in w for w in sec["spf_warnings"])
    assert any("pct=50%" in w for w in sec["dmarc_warnings"])
    assert sec["mta_sts_found"] is True
    assert sec["dkim"][0]["revoked"] is True

    port_spec = importlib.util.spec_from_file_location("port_vulnerability_scanner_v2", ROOT / "02_cybersecurity_recon" / "port_vulnerability_scanner.py")
    port_mod = importlib.util.module_from_spec(port_spec)
    port_spec.loader.exec_module(port_mod)
    assert port_mod.redact_public_ips("2001:db8::1 ::ffff:93.184.216.34 ::1 Bearer tokSecret") == "[REDACTED-IP] [REDACTED-IP] ::1 Bearer [REDACTED-SECRET]"
    assert "control characters" in port_mod.run_port_scan("127.0.0.1\r\n", [80])["error"]

    dns_spec = importlib.util.spec_from_file_location("subdomain_dns_enum_v2", ROOT / "02_cybersecurity_recon" / "subdomain_dns_enum.py")
    dns_mod = importlib.util.module_from_spec(dns_spec)
    dns_spec.loader.exec_module(dns_mod)
    hint = dns_mod.classify_takeover_cname_hint("abdelrahman-blog.github.io.", [])
    assert hint and "github.io" in hint
    assert dns_mod.classify_takeover_cname_hint("abdelrahman-blog.github.io.", ["185.199.108.153"]) is None


def test_seo_duplicate_canonical_dns_rebinding_and_port_scanner_privacy(monkeypatch):
    import importlib.util
    import socket
    from types import SimpleNamespace

    seo_spec = importlib.util.spec_from_file_location("meta_seo_auditor_v3", ROOT / "06_web_scraping_leads" / "meta_seo_auditor.py")
    seo_mod = importlib.util.module_from_spec(seo_spec)
    seo_spec.loader.exec_module(seo_mod)

    dup_html = """<html lang="en"><head>
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Security Portfolio & Tooling Hub</title>
      <meta name="description" content="Open-source cybersecurity and automation utilities documented in JSON-LD schema.">
      <link rel="canonical" href="https://example.org/a">
      <link rel="canonical" href="https://example.org/b">
      <meta property="og:title" content="Security Hub">
      <meta property="og:image" content="https://example.org/og.png">
      <script type="application/ld+json">{"@type": "SoftwareSourceCode", "name": "GhostRepo"}</script>
    </head><body><h1>Security Hub</h1></body></html>"""
    dup_res = seo_mod.audit_html_seo(dup_html)
    assert any("Multiple rel='canonical'" in w for w in dup_res["warnings"])
    assert dup_res["json_ld_unmirrored"] == ["GhostRepo"]

    raw_s = (
        "Proxy-Authorization: Basic dXNlcjpwYXNz password=\"qS!\" "
        "C:/Users/abdelrahman/seo.html C:/Users/Public/ok.html Basic docs"
    )
    scrub1 = seo_mod._redact_sensitive(raw_s)
    assert seo_mod._redact_sensitive(scrub1) == scrub1
    assert "dXNlcjpwYXNz" not in scrub1
    assert "qS!" not in scrub1
    assert "C:/Users/[REDACTED-USER]/seo.html" in scrub1
    assert "Basic docs" in scrub1

    # Block DNS rebinding toward 127.0.0.1 and redirect SSRF
    monkeypatch.setattr(seo_mod.socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 443))])
    assert seo_mod._is_internal_url("https://rebind.evil.test/") is True

    monkeypatch.setattr(seo_mod.socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))])
    if seo_mod.requests is not None:
        monkeypatch.setattr(
            seo_mod.requests,
            "get",
            lambda *a, **kw: SimpleNamespace(status_code=302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}, text=""),
        )
        redir_blocked = seo_mod.audit_url_seo("https://example.org/")
        assert redir_blocked["score"] == 0
        assert "ssrf" in redir_blocked["warnings"][0].lower()

    port_spec = importlib.util.spec_from_file_location("port_vulnerability_scanner_v3", ROOT / "02_cybersecurity_recon" / "port_vulnerability_scanner.py")
    port_mod = importlib.util.module_from_spec(port_spec)
    port_spec.loader.exec_module(port_mod)
    p_raw = "Proxy-Authorization: Basic dXNlcjpwYXNz password='p2' C:/Users/nuns/scans.md Basic docs"
    p_once = port_mod.redact_public_ips(p_raw)
    assert port_mod.redact_public_ips(p_once) == p_once
    assert "dXNlcjpwYXNz" not in p_once
    assert "p2" not in p_once
    assert "C:/Users/[REDACTED-USER]/scans.md" in p_once
    assert "Basic docs" in p_once


def test_seo_bounded_redirects_http_monitor_crlf_cors_and_full_redaction(monkeypatch):
    import importlib.util
    import socket
    import threading
    from types import SimpleNamespace

    seo_spec = importlib.util.spec_from_file_location("meta_seo_auditor_v4", ROOT / "06_web_scraping_leads" / "meta_seo_auditor.py")
    seo_mod = importlib.util.module_from_spec(seo_spec)
    seo_spec.loader.exec_module(seo_mod)

    seo_raw = (
        "Token bucket ok; Basic docs ready; bind=0.0.0.0:8080; home=/home/abdelrahman/bin; "
        "--password=\"qSec!\" {\"client_secret\": \"sec_12345\", \"Proxy-Authorization\": \"Basic dXNlcjpwYXNz\"} "
        "x-goog-api-key: raw_goog_1 ci=ghs_serviceToken1234 hf=hf_abcdef123456"
    )
    seo_once = seo_mod._redact_sensitive(seo_raw)
    assert seo_mod._redact_sensitive(seo_once) == seo_once
    assert "Token bucket ok" in seo_once and "Basic docs ready" in seo_once and "bind=0.0.0.0:8080" in seo_once
    assert "/home/[REDACTED-USER]/bin" in seo_once and "abdelrahman" not in seo_once
    for leaked in ("qSec!", "sec_12345", "dXNlcjpwYXNz", "raw_goog_1", "ghs_serviceToken1234", "hf_abcdef123456"):
        assert leaked not in seo_once

    monkeypatch.setattr(seo_mod.socket, "getaddrinfo", lambda *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))])
    if seo_mod.requests is not None:
        good_dest_html = """<html lang="en"><head>
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <title>Redirected Safe Landing Page Audit Title</title>
          <meta name="description" content="Comprehensive security and SEO audit landing destination verified safely after bounded redirect.">
          <link rel="canonical" href="https://example.org/final">
          <meta property="og:title" content="Final">
          <meta property="og:image" content="https://example.org/img.png">
        </head><body><h1>Final</h1></body></html>"""

        def fake_get(req_url, **kwargs):
            if req_url.endswith("/start"):
                return SimpleNamespace(status_code=302, headers={"Location": "/final"}, text="")
            return SimpleNamespace(status_code=200, headers={}, text=good_dest_html)

        monkeypatch.setattr(seo_mod.requests, "get", fake_get)
        followed = seo_mod.audit_url_seo("https://example.org/start")
        assert followed["score"] == 100
        assert followed["url"] == "https://example.org/final"

        monkeypatch.setattr(seo_mod.requests, "get", lambda *a, **kw: SimpleNamespace(status_code=302, headers={"Location": "https://example.org/loop"}, text=""))
        looped = seo_mod.audit_url_seo("https://example.org/loop", max_redirects=2)
        assert looped["score"] == 0
        assert "redirect hops" in looped["warnings"][0].lower()

    monkeypatch.undo()
    http_spec = importlib.util.spec_from_file_location("http_latency_monitor_v4", ROOT / "03_network_protocols" / "http_latency_monitor.py")
    http_mod = importlib.util.module_from_spec(http_spec)
    http_spec.loader.exec_module(http_mod)

    h_raw = "Token bucket ok; Basic docs; v6=[2001:db8::1]; Bearer ghs_serviceToken1234; C:/Users/abdelrahman/h.log; /home/abdelrahman/k"
    h_once = http_mod._redact_sensitive(h_raw)
    assert http_mod._redact_sensitive(h_once) == h_once
    assert "Token bucket ok" in h_once and "Basic docs" in h_once
    assert "2001:db8::1" not in h_once and "ghs_serviceToken1234" not in h_once
    assert "C:/Users/[REDACTED-USER]/h.log" in h_once
    assert "/home/[REDACTED-USER]/k" in h_once

    bad_crlf = http_mod.profile_http_endpoint("http://127.0.0.1/ok%0d%0aSet-Cookie:a=1")
    assert "control characters" in bad_crlf["error"]

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve_cors():
        conn, _ = srv.accept()
        with conn:
            _ = conn.recv(1024)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Access-Control-Allow-Origin: *\r\n"
                b"Access-Control-Allow-Credentials: true\r\n"
                b"Server: nginx/203.0.113.44\r\n"
                b"Connection: close\r\n\r\nok"
            )

    t = threading.Thread(target=_serve_cors, daemon=True)
    t.start()
    try:
        res = http_mod.profile_http_endpoint(f"http://127.0.0.1:{port}/cors", timeout=2.0)
        assert res["status_code"] == 200
        assert res["security_headers"]["cors_wildcard_credentials"] is True
        assert "203.0.113.44" not in res["security_headers"]["server"]
    finally:
        srv.close()
        t.join(timeout=1.0)


def test_arsenal_port_http_ssrf_guards_pdf_uri_stripping_and_seo_reserved_hosts(tmp_path):
    import importlib.util
    import pytest

    pypdf = pytest.importorskip("pypdf")

    # 1. port_vulnerability_scanner blocks metadata/unspecified/%0d targets & redacts /home/ + short keys
    port_spec = importlib.util.spec_from_file_location("port_scanner_v4", ROOT / "02_cybersecurity_recon" / "port_vulnerability_scanner.py")
    port_mod = importlib.util.module_from_spec(port_spec)
    port_spec.loader.exec_module(port_mod)

    for bad_tgt in ("169.254.169.254", "metadata.google.internal", "100.100.100.200", "host.onion", "host%0d%0a", "0.0.0.0", "::"):
        blk = port_mod.run_port_scan(bad_tgt, [80])
        assert "error" in blk and ("Blocked" in blk["error"] or "forbidden" in blk["error"])

    p_clean = port_mod.redact_public_ips("/home/abdelrahman/scan.log secret_key=s_99 sk-proj-short123456 0.0.0.0 198.51.100.4")
    assert p_clean == port_mod.redact_public_ips(p_clean)
    assert "/home/[REDACTED-USER]/scan.log" in p_clean
    assert "0.0.0.0" in p_clean and "s_99" not in p_clean and "sk-proj-short123456" not in p_clean and "198.51.100.4" not in p_clean

    # 2. http_latency_monitor blocks file:// scheme bypass, IMDS metadata, and detects CSP unsafe-inline
    http_spec = importlib.util.spec_from_file_location("http_mon_v5", ROOT / "03_network_protocols" / "http_latency_monitor.py")
    http_mod = importlib.util.module_from_spec(http_spec)
    http_spec.loader.exec_module(http_mod)

    for bad_url in ("file:///etc/passwd", "http://169.254.169.254/latest/", "http://metadata.google.internal/", "http://0.0.0.0:8080/"):
        m = http_mod.profile_http_endpoint(bad_url)
        assert m["error"] and ("Unsupported" in m["error"] or "Blocked" in m["error"])

    csp_audit = http_mod.audit_response_headers(
        "HTTP/1.1 200 OK\r\nContent-Security-Policy: script-src 'unsafe-inline'\r\nReferrer-Policy: unsafe-url\r\n\r\n"
    )
    assert csp_audit["csp_unsafe"] is True
    assert csp_audit["referrer_unsafe"] is True

    # 3. pdf_metadata_scrubber detects & strips percent-encoded javascript:/IMDS URIs and redacts /home/ paths
    pdf_spec = importlib.util.spec_from_file_location("pdf_scrubber_v4", ROOT / "05_pdf_document_tools" / "pdf_metadata_scrubber.py")
    pdf_mod = importlib.util.module_from_spec(pdf_spec)
    pdf_spec.loader.exec_module(pdf_mod)

    writer = pypdf.PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    writer.add_metadata({"/Creator": "/home/abdelrahman/doc.tex"})
    enc_js = pypdf.generic.DictionaryObject({
        pypdf.generic.NameObject("/Type"): pypdf.generic.NameObject("/Annot"),
        pypdf.generic.NameObject("/A"): pypdf.generic.DictionaryObject({
            pypdf.generic.NameObject("/S"): pypdf.generic.NameObject("/URI"),
            pypdf.generic.NameObject("/URI"): pypdf.generic.TextStringObject("java%00script:%61lert(1)"),
        }),
    })
    imds_uri = pypdf.generic.DictionaryObject({
        pypdf.generic.NameObject("/Type"): pypdf.generic.NameObject("/Annot"),
        pypdf.generic.NameObject("/A"): pypdf.generic.DictionaryObject({
            pypdf.generic.NameObject("/S"): pypdf.generic.NameObject("/URI"),
            pypdf.generic.NameObject("/URI"): pypdf.generic.TextStringObject("http://169.254.169.254/latest/"),
        }),
    })
    page[pypdf.generic.NameObject("/Annots")] = pypdf.generic.ArrayObject([enc_js, imds_uri])

    dirty_pdf = tmp_path / "dirty_triggers.pdf"
    with open(dirty_pdf, "wb") as f:
        writer.write(f)

    aud = pdf_mod.audit_pdf_metadata(str(dirty_pdf))
    assert {"/DangerousURI", "/MetadataURI"} <= set(aud["risk_flags"])
    assert "/home/[REDACTED-USER]/doc.tex" in aud["metadata"]["Creator"]

    clean_pdf = tmp_path / "clean_triggers.pdf"
    assert pdf_mod.scrub_pdf_metadata(str(dirty_pdf), str(clean_pdf)) is True
    post = pdf_mod.audit_pdf_metadata(str(clean_pdf))
    assert "/DangerousURI" not in post["risk_flags"]
    assert "/MetadataURI" not in post["risk_flags"]

    # 4. meta_seo_auditor blocks .onion / .home.arpa / .localdomain SSRF targets
    seo_spec = importlib.util.spec_from_file_location("meta_seo_v5", ROOT / "06_web_scraping_leads" / "meta_seo_auditor.py")
    seo_mod = importlib.util.module_from_spec(seo_spec)
    seo_spec.loader.exec_module(seo_mod)
    assert seo_mod._is_internal_url("http://svc.onion/") is True
    assert seo_mod._is_internal_url("http://box.home.arpa/") is True
    assert seo_mod._is_internal_url("http://bad.localdomain/") is True
