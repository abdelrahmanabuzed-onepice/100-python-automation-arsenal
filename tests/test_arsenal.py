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

        ready = threading.Event()

        def serve():
            ready.set()
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"220 mail.local ESMTP 93.184.216.34\r\n")

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        ready.wait(timeout=1.0)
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
    import pytest

    pytest.importorskip("bs4")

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
    import pytest

    pytest.importorskip("bs4")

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
    import pytest

    pytest.importorskip("bs4")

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


def test_cycle_244_ipv4_oid_boundaries_spf10_dmarc_sp_richmedia_and_csv_formula(tmp_path):
    import importlib.util
    import pytest
    pytest.importorskip("bs4")
    pypdf = pytest.importorskip("pypdf")
    PdfWriter = pypdf.PdfWriter
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    def _load(rel_path, name):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    seo_mod = _load("06_web_scraping_leads/meta_seo_auditor.py", "seo_c244")
    port_mod = _load("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c244")
    sub_mod = _load("02_cybersecurity_recon/subdomain_dns_enum.py", "sub_c244")
    http_mod = _load("03_network_protocols/http_latency_monitor.py", "http_c244")
    smtp_mod = _load("03_network_protocols/smtp_deliverability_checker.py", "smtp_c244")
    lead_mod = _load("06_web_scraping_leads/lead_contact_extractor.py", "lead_c244")
    hash_mod = _load("08_file_storage_systems/hash_integrity_verifier.py", "hash_c244")
    git_mod = _load("09_developer_productivity/git_repo_activity_analyzer.py", "git_c244")
    pdf_mod = _load("05_pdf_document_tools/pdf_metadata_scrubber.py", "pdf_c244")

    # 1. Dotted public IP filenames masked while 5-octet OIDs preserved across all 8 redactors
    sample_ip = "host_203.0.113.5.log oid=1.2.3.4.5"
    for fn in (
        seo_mod._redact_sensitive,
        port_mod.redact_public_ips,
        sub_mod.redact_public_ips,
        http_mod._redact_sensitive,
        smtp_mod.redact_public_ips,
        lead_mod._sanitize_text,
        hash_mod._redact_public_ips,
        git_mod._redact_public_ips,
    ):
        res = fn(sample_ip)
        assert "203.0.113.5" not in res
        assert "host_[REDACTED-IP].log" in res
        assert "1.2.3.4.5" in res

    # 2. --private-key / [secret=...] / semicolon Windows & Linux path boundaries
    sec_sample = "--private-key pk123 [secret=sec9] /home/abdelrahman/a;b C:\\Users\\abdelrahman\\c;d"
    for fn in (seo_mod._redact_sensitive, port_mod.redact_public_ips, http_mod._redact_sensitive):
        cleaned = fn(sec_sample)
        assert "pk123" not in cleaned and "sec9" not in cleaned and "abdelrahman" not in cleaned
        assert "/home/[REDACTED-USER]/a;b" in cleaned
        assert "[REDACTED-CREDENTIAL]" in cleaned or "[REDACTED-SECRET]" in cleaned

    # 3. SMTP checker distinguishes v=spf10 (not SPF) & warns on DMARC sp=none override
    def _mock_txt(name):
        if name == "example.org":
            return ["v=spf10 bogus", "v=spf1 ip4:203.0.113.5 -all"]
        if name == "_dmarc.example.org":
            return ["v=DMARC1; p=reject; sp=none; rua=mailto:dmarc@example.org"]
        return []

    orig_txt = smtp_mod.query_txt_record
    smtp_mod.query_txt_record = _mock_txt
    try:
        spf_dmarc = smtp_mod.check_spf_dmarc("example.org")
    finally:
        smtp_mod.query_txt_record = orig_txt
    assert spf_dmarc["spf_status"] == "strong"
    assert spf_dmarc["spf_count"] == 1
    assert not any("Multiple SPF" in w for w in spf_dmarc["spf_warnings"])
    assert any("sp=none" in w for w in spf_dmarc["dmarc_warnings"])

    # 4. Lead CSV sanitizer blocks whitespace/newline-prefixed spreadsheet formulas
    assert lead_mod._csv_safe(" =SUM(1,2)") == "' =SUM(1,2)"
    assert lead_mod._csv_safe("\n+201000") == "'\n+201000"

    # 5. PDF scrubber catches /Subtype /RichMedia & chained /Next /JS triggers and strips them
    writer = PdfWriter()
    page = writer.add_blank_page(width=300, height=400)
    richmedia = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/RichMedia"),
    })
    chained = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Link"),
        NameObject("/A"): DictionaryObject({
            NameObject("/S"): NameObject("/URI"),
            NameObject("/URI"): TextStringObject("https://example.org"),
            NameObject("/Next"): DictionaryObject({
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): TextStringObject("app.alert(1)"),
            }),
        }),
    })
    page[NameObject("/Annots")] = ArrayObject([richmedia, chained])
    dirty = tmp_path / "rich_c244.pdf"
    with open(dirty, "wb") as f:
        writer.write(f)
    pre = pdf_mod.audit_pdf_metadata(str(dirty))
    assert {"/RichMedia", "/JavaScript"} <= set(pre["risk_flags"])
    clean = tmp_path / "clean_c244.pdf"
    assert pdf_mod.scrub_pdf_metadata(str(dirty), str(clean)) is True
    post = pdf_mod.audit_pdf_metadata(str(clean))
    assert "/RichMedia" not in post["risk_flags"]
    assert "/JavaScript" not in post["risk_flags"]


def test_cycle_266_lead_scraper_ssrf_redirects_alt_ipv4_privacy_and_pdf_alt_imds(tmp_path):
    """Verify Cycle #266 lead scraper hop-by-hop SSRF redirect defense, alt-IPv4 IMDS checks, JSON privacy bounds, and PDF hex/dword/octal IMDS stripping."""
    import importlib.util
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import pytest
    pytest.importorskip("bs4")
    pypdf = pytest.importorskip("pypdf")
    PdfWriter = pypdf.PdfWriter
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "seo_c266")
    lead_mod = _load_mod("06_web_scraping_leads/lead_contact_extractor.py", "lead_c266")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_c266")
    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c266")
    pdf_mod = _load_mod("05_pdf_document_tools/pdf_metadata_scrubber.py", "pdf_c266")

    # 1. Privacy brace/quote boundaries + 12-char AQ. + short dotted SG. tokens
    raw_json = (
        '{"Authorization": "Bearer secret_tok_99", "aq": "AQ.Abcdef123456", '
        '"sg": "SG.PrefixToken123456.s4", "win": "C:\\Users\\abdelrahman", "nix": "/home/abdelrahman"}'
    )
    for fn in (seo_mod._redact_sensitive, http_mod._redact_sensitive, port_mod.redact_public_ips):
        cleaned = fn(raw_json)
        assert fn(cleaned) == cleaned
        for leak in ("secret_tok_99", "AQ.Abcdef123456", "PrefixToken123456", ".s4", "abdelrahman"):
            assert leak not in cleaned
        assert '"/home/[REDACTED-USER]"' in cleaned

    # 2. Offline hex/dword/octal IMDS, loopback, multicast & NaN timeout guards across SEO, Lead Scraper, HTTP & Port tools
    for bad_host in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "0x00000000", "224.0.0.1"):
        assert seo_mod._is_internal_url(f"http://{bad_host}/latest") is True
        lead_block = lead_mod.scrape_page_leads(f"http://{bad_host}/latest")
        assert "Blocked" in (lead_block.get("error") or "")
        http_block = http_mod.profile_http_endpoint(f"http://{bad_host}/latest")
        assert "Blocked" in (http_block.get("error") or "")
        port_block = port_mod.run_port_scan(bad_host, [80])
        assert "Blocked" in (port_block.get("error") or "")

    assert "Blocked" in (lead_mod.scrape_page_leads("file:///etc/passwd").get("error") or "")
    assert "positive finite" in (http_mod.profile_http_endpoint("https://example.com", timeout=float("nan")).get("error") or "")
    assert "positive finite" in (port_mod.run_port_scan("127.0.0.1", [80], timeout=True).get("error") or "")  # type: ignore[arg-type]

    # 3. Lead contact extractor blocks live 302 HTTP redirect toward cloud IMDS when allow_internal=True
    class _RedirectIMDS(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _RedirectIMDS)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        redir_res = lead_mod.scrape_page_leads(f"http://127.0.0.1:{srv.server_address[1]}/", allow_internal=True)
        assert "Redirect Blocked" in (redir_res.get("error") or "")
    finally:
        srv.server_close()
        t.join(timeout=2.0)

    # 4. PDF metadata scrubber detects and removes hex/dword/octal IMDS /URI triggers
    writer = PdfWriter()
    page = writer.add_blank_page(width=300, height=400)
    page[NameObject("/Annots")] = ArrayObject([
        DictionaryObject({
            NameObject("/Type"): NameObject("/Annot"),
            NameObject("/Subtype"): NameObject("/Link"),
            NameObject("/A"): DictionaryObject({
                NameObject("/S"): NameObject("/URI"),
                NameObject("/URI"): TextStringObject("http://0xa9fea9fe/latest/meta-data/"),
            }),
        })
    ])
    dirty = tmp_path / "alt_imds_c266.pdf"
    with open(dirty, "wb") as f:
        writer.write(f)
    assert "/MetadataURI" in pdf_mod.audit_pdf_metadata(str(dirty))["risk_flags"]
    clean = tmp_path / "alt_imds_clean_c266.pdf"
    assert pdf_mod.scrub_pdf_metadata(str(dirty), str(clean)) is True
    assert "/MetadataURI" not in pdf_mod.audit_pdf_metadata(str(clean))["risk_flags"]


def test_cycle_282_seo_scheme_timeout_port_bounds_and_paren_sg_privacy():
    """Verify Cycle #282 SEO scheme/timeout/whitespace SSRF blocks, port-scan bounds & bool guards, HTTP whitespace/suffix checks, and paren/SG. privacy."""
    import importlib.util
    import pytest

    pytest.importorskip("bs4")

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "seo_c282")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_c282")
    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c282")

    # 1. Parenthesis & short/10-char SG. privacy across all 3 auditors
    sample = (
        r"(token=parenSec) (C:\Users\abdelrahman) (/home/abdelrahman) "
        "sg1=SG.abc1234567.xyz1234567890 sg2=SG.PrefixToken123456.s4 sg3=SG.Abcdef123456."
    )
    for fn in (seo_mod._redact_sensitive, http_mod._redact_sensitive, port_mod.redact_public_ips):
        once = fn(sample)
        assert "(token=[" in once and ")" in once.split("(token=")[1].split(" ")[0]
        assert r"(C:\Users\[REDACTED-USER])" in once
        assert "(/home/[REDACTED-USER])" in once
        for leaked in ("parenSec", "abdelrahman", "abc1234567", "PrefixToken123456", "Abcdef123456"):
            assert leaked not in once
        assert fn(once) == once

    # 2. SEO blocks non-HTTP schemes (file:///etc/passwd -> never coerced to https://file:///), NaN timeouts, and internal host whitespace
    file_seo = seo_mod.audit_url_seo("file:///etc/passwd")
    assert file_seo["score"] == 0
    assert "Blocked" in file_seo["warnings"][0]

    nan_seo = seo_mod.audit_url_seo("https://example.com", timeout=float("nan"))
    assert nan_seo["score"] == 0
    assert "positive finite" in nan_seo["warnings"][0]

    assert seo_mod._is_internal_url("https://bad host.example/test") is True
    assert seo_mod._is_internal_url("https://host.invalid/test") is True

    # 3. Port scanner rejects whitespace, invalid/boolean/empty ports, and reserved suffixes
    assert "whitespace" in (port_mod.run_port_scan("127.0.0.1 bad", [80]).get("error") or "")
    assert "1..65535" in (port_mod.run_port_scan("127.0.0.1", [True]).get("error") or "")  # type: ignore[list-item]
    assert "1..65535" in (port_mod.run_port_scan("127.0.0.1", [70000]).get("error") or "")
    assert "1..65535" in (port_mod.run_port_scan("127.0.0.1", []).get("error") or "")
    assert "Blocked" in (port_mod.run_port_scan("box.lan", [80]).get("error") or "")

    # 4. HTTP monitor rejects internal host whitespace and .lan/.invalid suffixes
    assert "whitespace" in (http_mod.profile_http_endpoint("https://bad host.example/").get("error") or "")
    assert "Blocked" in (http_mod.profile_http_endpoint("https://box.invalid/").get("error") or "")




def test_cycle_299_dmarc_pct0_env_vault_leaks_junction_http_tabs_and_bearer_parens(tmp_path, monkeypatch):
    import importlib.util
    import os
    import subprocess
    import pytest

    pytest.importorskip("bs4")

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    smtp_mod = _load_mod("03_network_protocols/smtp_deliverability_checker.py", "smtp_c299")
    vault_mod = _load_mod("09_developer_productivity/env_config_generator_vault.py", "vault_c299")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_c299")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "seo_c299")
    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c299")

    # 1. DMARC p=reject; pct=0 downgrades dmarc_status & probe_smtp_recipient rejects bool/NaN/%09
    monkeypatch.setattr(
        smtp_mod,
        "query_txt_record",
        lambda qname: (
            ["v=spf1 -all"] if qname == "example.org"
            else (["v=DMARC1; p=reject; pct=0; rua=mailto:d@example.org"] if qname == "_dmarc.example.org" else [])
        ),
    )
    sec = smtp_mod.check_spf_dmarc("example.org")
    assert sec["dmarc_status"] == "weak"
    assert any("pct=0" in w for w in sec["dmarc_warnings"])

    for bad_kw in ({"port": True}, {"port": 70000}, {"timeout": True}, {"timeout": float("nan")}):
        with pytest.raises(ValueError):
            smtp_mod.probe_smtp_recipient("127.0.0.1", "a@example.com", **bad_kw)
    with pytest.raises(ValueError):
        smtp_mod.probe_smtp_recipient("127.0.0.1%09", "a@example.com")

    # 2. env_config_generator_vault detects SG./pplx-/csk-/gho_/xoxb- and skips NTFS junctions/symlinks
    ext_secret_dir = tmp_path / "external_keep"
    ext_secret_dir.mkdir()
    (ext_secret_dir / "ext.py").write_text('EXT_SECRET_KEY = "AIzaSyAbCdEfGhIjKlMnOpQr"\nVAL = os.getenv("OUTSIDE_ENV_VAR")\n', encoding="utf-8")

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text(
        'SG = "SG.abcdefgh.ijkl"\nPP = "pplx-1234567890abcd"\nCS = "csk-1234567890abcd"\n'
        'GH = "gho_1234567890abcd"\nSL = "xoxb-123456-7890ab"\nPORT = os.getenv("APP_PORT")\n',
        encoding="utf-8",
    )
    link_path = repo_dir / "linked_ext"
    if os.name == "nt":
        proc = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(link_path), str(ext_secret_dir)], capture_output=True)
        assert proc.returncode == 0
    else:
        os.symlink(ext_secret_dir, link_path, target_is_directory=True)

    vars_found = vault_mod.scan_for_env_variables(str(repo_dir))
    assert "APP_PORT" in vars_found
    assert "OUTSIDE_ENV_VAR" not in vars_found

    leaks = vault_mod.audit_for_secret_leaks(str(repo_dir))
    assert len(leaks) >= 5
    assert all("ext.py" not in f["file"] for f in leaks)

    # 3. Bearer ')' boundaries + HTTP/SEO tab/%09 SSRF checks + inspect_ssl_certificate bool/NaN bounds
    for fn in (http_mod._redact_sensitive, seo_mod._redact_sensitive, port_mod.redact_public_ips):
        out = fn("(Bearer tokSecret99)")
        assert out.startswith("(Bearer [") and out.endswith(")") and "tokSecret99" not in out

    assert "control characters" in (http_mod.profile_http_endpoint("https://example.com\t").get("error") or "")
    assert "control characters" in (http_mod.profile_http_endpoint("https://example.com/%09").get("error") or "")
    assert "Invalid TLS port" in (http_mod.inspect_ssl_certificate("example.com", port=True).get("error") or "")
    assert "Invalid TLS timeout" in (http_mod.inspect_ssl_certificate("example.com", timeout=float("nan")).get("error") or "")
    assert seo_mod._is_internal_url("https://example.com\t") is True
    assert seo_mod._is_internal_url("https://example.com/%09") is True


def test_cycle_321_privacy_0_8_query_at_rebinding_disk_root_pdf_triggers_and_guards(
    tmp_path, monkeypatch
):
    import importlib.util
    import os
    import socket
    import subprocess
    import pytest
    pytest.importorskip("bs4")
    pypdf = pytest.importorskip("pypdf")
    PdfWriter = pypdf.PdfWriter
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_c321")
    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c321")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "seo_c321")
    sub_mod = _load_mod("02_cybersecurity_recon/subdomain_dns_enum.py", "sub_c321")
    pdf_mod = _load_mod("05_pdf_document_tools/pdf_metadata_scrubber.py", "pdf_c321")
    disk_mod = _load_mod("01_windows_sysadmin/disk_space_guard.py", "disk_c321")

    # 1. 0.0.0.0/8 treated as local/blocked across HTTP, Port, SEO & Subdomain; query-string @ preserved
    q_url = "https://example.org/cb?next=mailto:alice@example.org#tab"
    assert http_mod._redact_sensitive(q_url) == q_url
    assert seo_mod._redact_sensitive(q_url) == q_url
    assert "0.0.0.1" in http_mod._redact_sensitive("bind 0.0.0.1")
    assert "0.0.0.1" in port_mod.redact_public_ips("bind 0.0.0.1")
    assert "0.0.0.1" in sub_mod.redact_public_ips("bind 0.0.0.1")
    assert "Blocked" in (http_mod.profile_http_endpoint("http://0.0.0.1/").get("error") or "")
    assert "Blocked" in (port_mod.run_port_scan("0.0.0.1", [80]).get("error") or "")
    assert seo_mod._is_internal_url("http://0.0.0.1/") is True

    # 2. Multi-record DNS rebinding (public + IMDS on 2nd A record) blocked in HTTP & Port scanner
    multi_infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0)),
    ]
    monkeypatch.setattr(http_mod.socket, "getaddrinfo", lambda *a, **kw: multi_infos)
    assert "blocked" in (http_mod.profile_http_endpoint("https://rebind.example.org/").get("error") or "").lower()
    monkeypatch.setattr(port_mod.socket, "getaddrinfo", lambda *a, **kw: multi_infos)
    assert "blocked" in (port_mod.run_port_scan("rebind.example.org", [80]).get("error") or "").lower()
    assert "control" in (port_mod.run_port_scan("example.org\x7f", [80]).get("error") or "").lower()
    assert "concurrency" in (port_mod.run_port_scan("93.184.216.34", [80], concurrency=True).get("error") or "").lower()  # type: ignore[arg-type]

    # 3. Subdomain normalize_domain rejects %09/C0/DEL and run_enumeration rejects bool threads
    with pytest.raises(ValueError):
        sub_mod.normalize_domain("example.org\x7f")
    with pytest.raises(ValueError):
        sub_mod.run_enumeration("example.org", ["www"], threads=True, check_wildcard=False)  # type: ignore[arg-type]

    # 4. PDF scrubber detects & removes per-page /Metadata, /PieceInfo, /FileAttachment, /Screen & ms-word: URI
    writer = PdfWriter()
    page = writer.add_blank_page(width=250, height=250)
    page[NameObject("/PieceInfo")] = DictionaryObject({NameObject("/Tag"): TextStringObject("secret")})
    file_att = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/FileAttachment"),
    })
    screen_ann = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Screen"),
    })
    msword_uri = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Link"),
        NameObject("/A"): DictionaryObject({
            NameObject("/S"): NameObject("/URI"),
            NameObject("/URI"): TextStringObject("ms-word:ofe|u|https://evil.example/doc.docx"),
        }),
    })
    page[NameObject("/Annots")] = ArrayObject([file_att, screen_ann, msword_uri])
    dirty_pdf = tmp_path / "c321_dirty.pdf"
    with open(dirty_pdf, "wb") as f:
        writer.write(f)
    pre_audit = pdf_mod.audit_pdf_metadata(str(dirty_pdf))
    assert {"/PieceInfo", "/FileAttachment", "/Screen", "/DangerousURI"} <= set(pre_audit["risk_flags"])

    clean_pdf = tmp_path / "c321_clean.pdf"
    assert pdf_mod.scrub_pdf_metadata(str(dirty_pdf), str(clean_pdf)) is True
    post_audit = pdf_mod.audit_pdf_metadata(str(clean_pdf))
    for removed in ("/PieceInfo", "/FileAttachment", "/Screen", "/DangerousURI"):
        assert removed not in post_audit["risk_flags"]

    # 5. disk_space_guard rejects top-level NTFS junction / symlink roots and bool parameters cleanly
    real_dir = tmp_path / "real_keep"
    real_dir.mkdir()
    (real_dir / "a.txt").write_text("hello", encoding="utf-8")
    junction_dir = tmp_path / "junction_root"
    if os.name == "nt":
        j_proc = subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(junction_dir), str(real_dir)], capture_output=True)
        assert j_proc.returncode == 0
    else:
        os.symlink(real_dir, junction_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="Refusing symlink"):
        disk_mod.scan_storage(str(junction_dir))
    with pytest.raises(ValueError, match="top_n"):
        disk_mod.scan_storage(str(real_dir), top_n=True)  # type: ignore[arg-type]
    with pytest.raises(FileNotFoundError):
        disk_mod.scan_storage(str(tmp_path / "missing_dir_xyz"))


def test_cycle_341_pdf_acroform_imds_merge_atomic_reparse_precision_nonnumeric_port_and_exif_guards(
    tmp_path, monkeypatch
):
    import importlib.util
    import types
    import pytest
    from pathlib import Path
    pytest.importorskip("bs4")
    pypdf = pytest.importorskip("pypdf")
    PdfWriter = pypdf.PdfWriter
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    scrubber = _load_mod("05_pdf_document_tools/pdf_metadata_scrubber.py", "scrubber_c341")
    merger = _load_mod("05_pdf_document_tools/pdf_merge_splitter.py", "merger_c341")
    disk_mod = _load_mod("01_windows_sysadmin/disk_space_guard.py", "disk_c341")
    hash_mod = _load_mod("08_file_storage_systems/hash_integrity_verifier.py", "hash_c341")
    vault_mod = _load_mod("09_developer_productivity/env_config_generator_vault.py", "vault_c341")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_c341")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "seo_c341")
    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c341")
    exif_mod = _load_mod("10_media_image_processing/image_exif_sanitizer.py", "exif_c341")

    # 1. PDF IMDS URI host unspecified/multicast + AcroForm /Fields /AA & /A scrub + size cap + fsync
    for bad_uri_host in ("0.0.0.0", "::", "224.0.0.1"):
        assert scrubber._is_imds_uri_host(bad_uri_host) is True

    w = PdfWriter()
    w.add_blank_page(width=200, height=200)
    fld = DictionaryObject({
        NameObject("/FT"): NameObject("/Tx"),
        NameObject("/T"): TextStringObject("Field1"),
        NameObject("/AA"): DictionaryObject({NameObject("/K"): DictionaryObject({NameObject("/S"): NameObject("/JavaScript")})}),
        NameObject("/A"): DictionaryObject({NameObject("/S"): NameObject("/URI"), NameObject("/URI"): TextStringObject("http://0.0.0.0/hook")}),
    })
    w._root_object[NameObject("/AcroForm")] = DictionaryObject({
        NameObject("/Fields"): ArrayObject([fld]),
        NameObject("/CO"): ArrayObject([]),
    })
    dirty_acro = tmp_path / "dirty_acro.pdf"
    with open(dirty_acro, "wb") as fh:
        w.write(fh)

    pre = scrubber.audit_pdf_metadata(str(dirty_acro))
    assert {"/AA", "/MetadataURI", "/AcroFormCO"} <= set(pre["risk_flags"])

    clean_acro = tmp_path / "clean_acro.pdf"
    fsync_calls = []
    real_fsync = scrubber.os.fsync
    with monkeypatch.context() as mp:
        mp.setattr(scrubber.os, "fsync", lambda fd: (fsync_calls.append(fd), real_fsync(fd))[1])
        assert scrubber.scrub_pdf_metadata(str(dirty_acro), str(clean_acro)) is True
        assert len(fsync_calls) == 1
    post = scrubber.audit_pdf_metadata(str(clean_acro))
    assert post["risk_flags"] == []

    # 2. pdf_merge_splitter atomic fsync, size cap, overwrite/bool/symlink guards
    merged_pdf = tmp_path / "merged.pdf"
    m_fsync = []
    with monkeypatch.context() as mp:
        mp.setattr(merger.os, "fsync", lambda fd: (m_fsync.append(fd), real_fsync(fd))[1])
        assert merger.merge_pdfs([str(clean_acro), str(clean_acro)], str(merged_pdf)) == 2
        assert len(m_fsync) == 1
        split_out = tmp_path / "split.pdf"
        assert merger.split_pdf(str(merged_pdf), str(split_out), "1", rotate_deg=90) == 1
        assert len(m_fsync) == 2

    with pytest.raises(ValueError, match="overwrite"):
        merger.merge_pdfs([str(clean_acro)], str(clean_acro))
    with pytest.raises(ValueError, match="rotate_deg"):
        merger.split_pdf(str(clean_acro), str(tmp_path / "x.pdf"), "1", rotate_deg=True)  # type: ignore[arg-type]
    with monkeypatch.context() as mp:
        mp.setattr(merger, "_MAX_PDF_BYTES", 8)
        with pytest.raises(ValueError, match="maximum allowed size"):
            merger.split_pdf(str(clean_acro), str(tmp_path / "x2.pdf"), "1")

    # 3. NTFS reparse tag precision across arsenal modules (OneDrive 0x9000101A vs junction 0xA0000003)
    fake_lstat = lambda p: types.SimpleNamespace(
        st_mode=0o100644,
        st_file_attributes=0x400,
        st_reparse_tag=0x9000101A if "onedrive" in str(p) else (0xA0000003 if "junction" in str(p) else 0),
    )
    od_p = tmp_path / "onedrive_doc"
    jn_p = tmp_path / "junction_doc"
    for mod, fn_name in (
        (scrubber, "_is_symlink_or_reparse"),
        (merger, "_is_symlink_or_reparse"),
        (disk_mod, "_is_reparse_or_symlink"),
        (hash_mod, "_is_reparse_or_symlink"),
        (vault_mod, "_is_reparse_or_symlink"),
        (exif_mod, "_is_reparse_or_symlink"),
    ):
        fn = getattr(mod, fn_name)
        with monkeypatch.context() as mp:
            mp.setattr(mod.os.path, "islink", lambda p: False)
            mp.setattr(mod.os, "lstat", fake_lstat)
            assert fn(od_p) is False
            assert fn(jn_p) is True

    # 4. Extended _KV_SECRET_RE & http.client nonnumeric port userinfo scrubbing
    sec_line = "x_auth_token=tok1 db_password='secret2' proxy_pass=px3 smtp_pass=mail4 nonnumeric port: 'pwLeak9@203.0.113.5'"
    for fn in (http_mod._redact_sensitive, seo_mod._redact_sensitive):
        s_out = fn(sec_line)
        for leak in ("tok1", "secret2", "px3", "mail4", "pwLeak9", "203.0.113.5"):
            assert leak not in s_out
        assert "[REDACTED-IP]" in s_out
        assert fn(s_out) == s_out
    p_out = port_mod.redact_public_ips("db_password='secret2' smtp_pass=mail4")
    assert "secret2" not in p_out and "mail4" not in p_out

    # 5. EXIF sanitizer rejects symlinks
    sym_img = tmp_path / "sym.png"
    with monkeypatch.context() as mp:
        mp.setattr(exif_mod.os.path, "islink", lambda p: str(p) == str(sym_img))
        with pytest.raises(ValueError, match="symlink/reparse"):
            exif_mod.audit_image_exif(str(sym_img))
        assert exif_mod.strip_image_exif(sym_img, tmp_path / "out.png") is False


def test_cycle_354_port_smtp_redaction_ancestor_junctions_and_dns_timeout(tmp_path, monkeypatch):
    import importlib.util
    import os
    import stat
    from types import SimpleNamespace
    import pytest
    pypdf = pytest.importorskip("pypdf")
    PdfWriter = pypdf.PdfWriter

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_c354")
    smtp_mod = _load_mod("03_network_protocols/smtp_deliverability_checker.py", "smtp_c354")
    scrubber = _load_mod("05_pdf_document_tools/pdf_metadata_scrubber.py", "scrubber_c354")
    merger = _load_mod("05_pdf_document_tools/pdf_merge_splitter.py", "merger_c354")

    # 1. nonnumeric port + extended secrets + non-str guards + idempotency in port & smtp checkers
    sample = (
        r"InvalidURL: nonnumeric port: 'bob:PwLeak99@198.51.100.44' "
        r"session_token=s1 id_token=i2 csrf_token=c3 X-CSRF-Token: xc4 "
        r"https://u:p@example.org C:\Users\Abdelrahman\mail.txt"
    )
    for fn in (port_mod.redact_public_ips, smtp_mod.redact_public_ips):
        once = fn(sample)
        for leak in ("bob", "PwLeak99", "198.51.100.44", "s1", "i2", "c3", "xc4", "u:p", "Abdelrahman"):
            assert leak not in once
        assert "[REDACTED-IP]" in once
        assert "[REDACTED-SECRET]" in once
        assert "[REDACTED-USER]" in once
        assert fn(once) == once
        assert fn(None) == ""  # type: ignore[arg-type]
        assert fn(12345) == "12345"  # type: ignore[arg-type]

    # 2. Ancestor NTFS junction rejection across PDF scrubber & merger (+ OneDrive cloud tag pass-through)
    parent_dir = tmp_path / "pdf_parent"
    sub_dir = parent_dir / "nested"
    sub_dir.mkdir(parents=True)
    in_pdf = sub_dir / "sample.pdf"
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    with open(in_pdf, "wb") as fh:
        writer.write(fh)

    real_lstat = os.lstat

    def _onedrive_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0x9000101A)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _onedrive_lstat)
        assert scrubber._has_symlink_or_reparse_ancestor(in_pdf) is False
        assert merger._has_symlink_or_reparse_ancestor(in_pdf) is False

    def _junction_parent_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _junction_parent_lstat)
        assert scrubber._has_symlink_or_reparse_ancestor(in_pdf) is True
        with pytest.raises(ValueError, match="symlink/reparse"):
            scrubber.audit_pdf_metadata(str(in_pdf))
        with pytest.raises(ValueError, match="symlink/reparse"):
            scrubber.scrub_pdf_metadata(str(in_pdf), str(sub_dir / "out.pdf"))
        with pytest.raises(ValueError, match="symlink/reparse"):
            merger.merge_pdfs([str(in_pdf)], str(sub_dir / "merged.pdf"))
        with pytest.raises(ValueError, match="symlink/reparse"):
            merger.split_pdf(str(in_pdf), str(sub_dir / "split.pdf"), "1")

    # 3. SMTP query_txt_record sets explicit DNS resolver timeout & lifetime (no indefinite hang)
    if smtp_mod.HAS_DNSPY:
        seen_cfg = {}

        class _FakeResolver:
            def __init__(self):
                self.nameservers = []
                self.timeout = None
                self.lifetime = None

            def resolve(self, qname, rtype):
                seen_cfg["timeout"] = self.timeout
                seen_cfg["lifetime"] = self.lifetime
                return []

        with monkeypatch.context() as mp:
            mp.setattr(smtp_mod.dns.resolver, "Resolver", _FakeResolver)
            assert smtp_mod.query_txt_record("example.com") == []
            assert seen_cfg["timeout"] == 3.0
            assert seen_cfg["lifetime"] == 3.0


def test_cycle_379_imds_local_xsrf_zone_and_non_str_guards(tmp_path, monkeypatch):
    """Verify Azure/Oracle/Tencent IMDS & .local blocks, %zone IPv6 + XSRF scrubbing, non-str guards, and ancestor junctions."""
    import importlib.util
    import stat
    from types import SimpleNamespace
    import pytest

    pytest.importorskip("bs4")

    def _load_mod(rel: str, name: str):
        spec = importlib.util.spec_from_file_location(name, ROOT / rel)
        mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(mod)
        return mod

    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "meta_seo_auditor_379")
    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_vulnerability_scanner_379")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_latency_monitor_379")

    # 1. Non-str & expanded cloud IMDS + .local SSRF blocks
    assert seo_mod._is_internal_url(None) is True
    assert seo_mod._is_internal_url(12345) is True
    bad_seo = seo_mod.audit_url_seo(12345)
    assert bad_seo["score"] == 0 and bad_seo["warnings"]

    for target_url in (
        "http://168.63.129.16/machine/?comp=goalstate",
        "http://192.0.0.192/opc/v2/instance/",
        "http://metadata.azure.internal/metadata/instance",
        "http://metadata.tencentyun.com/latest/meta-data/",
        "http://[::ffff:168.63.129.16]/machine",
    ):
        assert seo_mod._is_internal_url(target_url) is True

    for net_url in (
        "http://168.63.129.16/machine",
        "http://192.0.0.192/opc/v2/instance/",
        "http://metadata.azure.internal/",
        "http://metadata.tencentyun.com/",
        "http://nas.local/",
    ):
        http_res = http_mod.profile_http_endpoint(net_url, timeout=0.5)
        assert "Blocked" in (http_res.get("error") or "")

    assert "non-empty string" in (http_mod.profile_http_endpoint(12345, timeout=0.5).get("error") or "")
    assert "non-empty string" in (port_mod.run_port_scan(12345, [80]).get("error") or "")

    for host in ("168.63.129.16", "192.0.0.192", "metadata.azure.internal", "metadata.tencentyun.com", "printer.local"):
        port_res = port_mod.run_port_scan(host, [80], concurrency=1, timeout=0.2)
        assert "Blocked" in (port_res.get("error") or "")

    # 2. Scoped IPv6 (%zone), XSRF/CSRF cookies/headers, and non-str redaction parity
    sample = "addr=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrfVal123 csrftoken=csrfCookie99"
    for fn in (seo_mod._redact_sensitive, http_mod._redact_sensitive, port_mod.redact_public_ips):
        assert fn(None) == ""
        assert fn(42) == "42"
        scrubbed = fn(sample)
        assert "2001:db8::1" not in scrubbed and "2001:db8::2" not in scrubbed
        assert "[fe80::1%eth0]" in scrubbed
        assert "xsrfVal123" not in scrubbed and "csrfCookie99" not in scrubbed
        assert "[REDACTED-IP]" in scrubbed

    # 3. meta_seo_auditor CLI --out refuses junction/symlink grandparent ancestor
    html_src = tmp_path / "sample.html"
    html_src.write_text("<html lang='en'><head><title>Test</title></head><body><h1>Hi</h1></body></html>", encoding="utf-8")
    gp = tmp_path / "gp"
    sub = gp / "sub"
    sub.mkdir(parents=True, exist_ok=True)
    out_json = sub / "seo_out.json"
    real_lstat = os.lstat

    def _gp_junction_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(gp):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _gp_junction_lstat)
        mp.setattr("sys.argv", ["meta_seo_auditor.py", str(html_src), "--file", "--out", str(out_json), "--json"])
        with pytest.raises(SystemExit) as exc:
            seo_mod.main()
        assert exc.value.code == 2
        assert not out_json.exists()

    # 4. Verify CLI --file works cleanly when there is no junction/symlink ancestor (fixes Path(args.file) TypeError)
    clean_out = tmp_path / "clean_seo.json"
    with monkeypatch.context() as mp:
        mp.setattr("sys.argv", ["meta_seo_auditor.py", str(html_src), "--file", "--out", str(clean_out), "--json"])
        seo_mod.main()
    assert clean_out.exists() and '"title": "Test"' in clean_out.read_text(encoding="utf-8")


def test_cycle_408_apikey_http_grandparent_junction_and_seo_file_cap(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key scrubbing across security/HTTP/SEO tools, grandparent junction blocking in HTTP CLI, and 32 MiB SEO cap."""
    import importlib.util
    import os
    import stat
    from pathlib import Path
    from types import SimpleNamespace
    import pytest

    pytest.importorskip("bs4")
    root = Path(__file__).resolve().parent.parent

    def _load_mod(rel_path: str, name: str):
        spec = importlib.util.spec_from_file_location(name, str(root / rel_path))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_vulnerability_scanner_408")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_latency_monitor_408")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "meta_seo_auditor_408")

    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    for fn in (port_mod.redact_public_ips, http_mod._redact_sensitive, seo_mod._redact_sensitive):
        once = fn(sample)
        assert fn(once) == once
        for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
            assert leak not in once
        assert "--api-key [REDACTED" in once

    gp = tmp_path / "http_gp"
    sub = gp / "nested"
    sub.mkdir(parents=True)
    out_http = sub / "latency.json"
    real_lstat = os.lstat

    def _gp_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(gp):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _gp_lstat)
        mp.setattr("sys.argv", ["http_latency_monitor.py", "http://127.0.0.1:1", "--timeout", "0.1", "--out", str(out_http), "--json"])
        with pytest.raises(SystemExit) as exc:
            http_mod.main()
        assert exc.value.code == 2
        assert not out_http.exists()

    big_html = tmp_path / "big.html"
    big_html.write_text("<html></html>", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "getsize", lambda _p: (32 * 1024 * 1024) + 1)
        mp.setattr("sys.argv", ["meta_seo_auditor.py", str(big_html), "--file", "--json"])
        with pytest.raises(SystemExit) as exc:
            seo_mod.main()
        assert exc.value.code == 2


def test_cycle_431_cli_flag_guards_non_secret_and_fail_closed_seo_http_port_toctou(
    tmp_path, monkeypatch
) -> None:
    """Verify (?<!-) CLI guards, non-secret safety, fail-closed lstat, and S_ISREG HTML read across arsenal tools."""
    import importlib.util
    import os
    import stat
    from pathlib import Path
    from types import SimpleNamespace
    import pytest

    pytest.importorskip("bs4")
    root = Path(__file__).resolve().parent.parent

    def _load_mod(rel_path: str, name: str):
        spec = importlib.util.spec_from_file_location(name, str(root / rel_path))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_vulnerability_scanner_431")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_latency_monitor_431")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "meta_seo_auditor_431")

    sample = (
        "token=ApiKey Secret~Key_1234 "
        "--token Secret~Key_1234 "
        "-api-key singleHyphen99 "
        "note=the apikey is missing "
        "non-secret value"
    )
    for fn in (port_mod.redact_public_ips, http_mod._redact_sensitive, seo_mod._redact_sensitive):
        once = fn(sample)
        assert fn(once) == once
        for leak in ("Secret~Key_1234", "singleHyphen99"):
            assert leak not in once
        assert "token=ApiKey [REDACTED" in once
        assert "--token [REDACTED" in once
        assert "-api-key [REDACTED" in once
        assert "the apikey is missing" in once
        assert "non-secret value" in once

    # meta_seo_auditor --file rejects FIFO/non-regular files and PermissionError in lstat
    html_src = tmp_path / "sample.html"
    html_src.write_text("<html><head><title>OK</title></head><body><h1>Hi</h1></body></html>", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0))
        mp.setattr("sys.argv", ["meta_seo_auditor.py", str(html_src), "--file", "--json"])
        with pytest.raises(SystemExit) as exc:
            seo_mod.main()
        assert exc.value.code == 2

    real_lstat = os.lstat

    def _perm_on_target(target_path: Path):
        def _inner(p, *args, **kwargs):
            if os.fspath(p) == str(target_path):
                raise PermissionError("blocked")
            return real_lstat(p, *args, **kwargs)
        return _inner

    http_out = tmp_path / "http_perm.json"
    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _perm_on_target(http_out))
        mp.setattr("sys.argv", ["http_latency_monitor.py", "http://127.0.0.1:1", "--timeout", "0.1", "--out", str(http_out), "--json"])
        with pytest.raises(SystemExit) as exc:
            http_mod.main()
        assert exc.value.code == 2
        assert not http_out.exists()

    port_out = tmp_path / "port_perm.json"
    with monkeypatch.context() as mp:
        mp.setattr(
            port_mod,
            "run_port_scan",
            lambda *a, **k: {"target": "127.0.0.1", "duration_sec": 0.01, "open_ports_count": 0, "open_ports": []},
        )
        mp.setattr(os, "lstat", _perm_on_target(port_out))
        mp.setattr("sys.argv", ["port_vulnerability_scanner.py", "127.0.0.1", "--out", str(port_out), "--json"])
        with pytest.raises(ValueError, match="Refusing symlink/reparse"):
            port_mod.main()
        assert not port_out.exists()


def test_cycle_453_hyphen_bearer_smtp_prose_ssl_ssrf_and_seo_html_toctou(
    tmp_path, monkeypatch
) -> None:
    """Verify hyphenated Bearer nodeIDs, non-bearer check-up & SMTP prose safety, SSL IMDS/IPv6 SNI guards, and SEO HTML TOCTOU parity."""
    import importlib.util
    import os
    import socket
    import stat
    from pathlib import Path
    from types import SimpleNamespace
    import pytest

    pytest.importorskip("bs4")
    root = Path(__file__).resolve().parent.parent

    def _load_mod(rel_path: str, name: str):
        spec = importlib.util.spec_from_file_location(name, str(root / rel_path))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_vulnerability_scanner_453")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_latency_monitor_453")
    smtp_mod = _load_mod("03_network_protocols/smtp_deliverability_checker.py", "smtp_deliverability_checker_453")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "meta_seo_auditor_453")

    sample = (
        "node[foo-Bearer tokNode88] "
        "[203.0.113.55-Bearer tokSecret77] "
        "v6=[2001:db8::42%eth0] "
        "Authorization: ApiKey Secret~Key_1234 "
        "non-bearer header non-bearer check-up non-token label non-secret value post-token summary"
    )
    for fn in (
        port_mod.redact_public_ips,
        http_mod._redact_sensitive,
        smtp_mod.redact_public_ips,
        seo_mod._redact_sensitive,
    ):
        once = fn(sample)
        assert fn(once) == once
        for leak in ("tokNode88", "tokSecret77", "203.0.113.55", "2001:db8::42", "Secret~Key_1234"):
            assert leak not in once
        assert "node[foo-Bearer [REDACTED" in once
        assert "[[REDACTED-IP]-Bearer [REDACTED" in once
        for prose in (
            "non-bearer header",
            "non-bearer check-up",
            "non-token label",
            "non-secret value",
            "post-token summary",
        ):
            assert prose in once

    # Direct inspect_ssl_certificate blocks IMDS/localdomains and normalizes bracketed IPv6 %zone server_hostname
    for bad_tls_target in ("169.254.169.254", "metadata.azure.internal", "printer.local"):
        res_bad = http_mod.inspect_ssl_certificate(bad_tls_target)
        assert res_bad["error"] and "Blocked" in res_bad["error"]

    seen_sni = []

    class _FakeSSock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def version(self):
            return "TLSv1.3"

        def getpeercert(self):
            return {"subject": ((("commonName", "v6.example.org"),),)}

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _FakeCtx:
        def wrap_socket(self, _sock, server_hostname=None):
            seen_sni.append(server_hostname)
            return _FakeSSock()

    with monkeypatch.context() as mp:
        mp.setattr(http_mod.socket, "getaddrinfo", lambda h, p, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::42", p, 0, 0))])
        mp.setattr(http_mod.socket, "create_connection", lambda *a, **k: _FakeConn())
        mp.setattr(http_mod.ssl, "create_default_context", lambda: _FakeCtx())
        res_v6 = http_mod.inspect_ssl_certificate("[2001:db8::42%eth0]")
    assert res_v6["subject"] == "v6.example.org"
    assert seen_sni == ["2001:db8::42"]

    # meta_seo_auditor --file blocks TOCTOU inode swap between lstat and fstat
    html_src = tmp_path / "toctou_seo.html"
    html_src.write_text("<html><head><title>SEO</title></head><body><h1>Hi</h1></body></html>", encoding="utf-8")
    real_lstat = os.lstat

    def _toctou_lstat(p, *args, **kwargs):
        if os.fspath(p) == str(html_src):
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_file_attributes=0,
                st_size=20,
                st_dev=777777,
                st_ino=666666,
            )
        return real_lstat(p, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _toctou_lstat)
        mp.setattr("sys.argv", ["meta_seo_auditor.py", str(html_src), "--file", "--json"])
        with pytest.raises(SystemExit) as exc:
            seo_mod.main()
        assert exc.value.code == 2


def test_cycle_471_non_secret_kv_seo_relative_canonical_and_pdf_kids_imds_toctou(
    tmp_path, monkeypatch
) -> None:
    """Verify hyphenated non-secret KV preservation, relative canonical warning, and PDF /Kids + IMDS + TOCTOU guards."""
    import importlib.util
    import os
    import stat
    from pathlib import Path
    from types import SimpleNamespace
    import pytest

    pytest.importorskip("bs4")
    root = Path(__file__).resolve().parent.parent

    def _load_mod(rel_path: str, name: str):
        spec = importlib.util.spec_from_file_location(name, str(root / rel_path))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    port_mod = _load_mod("02_cybersecurity_recon/port_vulnerability_scanner.py", "port_vulnerability_scanner_471")
    http_mod = _load_mod("03_network_protocols/http_latency_monitor.py", "http_latency_monitor_471")
    smtp_mod = _load_mod("03_network_protocols/smtp_deliverability_checker.py", "smtp_deliverability_checker_471")
    pdf_mod = _load_mod("05_pdf_document_tools/pdf_metadata_scrubber.py", "pdf_metadata_scrubber_471")
    seo_mod = _load_mod("06_web_scraping_leads/meta_seo_auditor.py", "meta_seo_auditor_471")

    # 1. Non-secret hyphenated KV prose stays intact while hyphen-attached secrets redact across all 4 modules
    sample = (
        "non-secret=keepme non-token=safe non-password=keep "
        "api-key read-only mode "
        "node[foo-Bearer tokNode88] app-token=HyphenTok88 helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    for fn in (
        port_mod.redact_public_ips,
        http_mod._redact_sensitive,
        smtp_mod.redact_public_ips,
        seo_mod._redact_sensitive,
    ):
        cleaned = fn(sample)
        assert fn(cleaned) == cleaned
        for kept in ("non-secret=keepme", "non-token=safe", "non-password=keep", "api-key read-only mode"):
            assert kept in cleaned
        for leak in ("tokNode88", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
            assert leak not in cleaned
        assert "node[foo-Bearer [REDACTED" in cleaned
        assert "app-token=[REDACTED" in cleaned
        assert "helper-[REDACTED-IP]-token=[REDACTED" in cleaned
        assert "secret=[REDACTED" in cleaned

    # 2. SEO auditor catches relative rel=canonical and empty-first duplicate canonicals
    rel_html = (
        '<html lang="en"><head><title>Valid Portfolio SEO Page Title Here</title>'
        '<meta name="description" content="Complete valid meta description exceeding seventy characters for SEO validation">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta property="og:title" content="Test"><meta property="og:image" content="https://example.org/img.png">'
        '<link rel="canonical" href="/relative/path">'
        '</head><body><h1>Headline</h1></body></html>'
    )
    rel_audit = seo_mod.audit_html_seo(rel_html)
    assert any("absolute http(s)" in w for w in rel_audit["warnings"])

    # 3. PDF scrubber detects ms-cxh:/powershell:/Azure/Oracle IMDS, nested /Kids triggers, and TOCTOU swaps
    for uri in ("ms-cxh://signin.example", "ms-cxh-full://setup", "powershell:whoami", "jscript:eval(1)"):
        assert pdf_mod._classify_uri_risk(uri) == "/DangerousURI"
    for imds in (
        "http://168.63.129.16/machine",
        "http://192.0.0.192/opc/v2/instance/",
        "http://metadata.azure.internal/metadata/instance",
        "http://metadata.tencentyun.com/latest/meta-data/",
    ):
        assert pdf_mod._classify_uri_risk(imds) == "/MetadataURI"

    pypdf = pytest.importorskip("pypdf")
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    w = pypdf.PdfWriter()
    w.add_blank_page(width=200, height=200)
    kid_widget = DictionaryObject({
        NameObject("/Subtype"): NameObject("/Widget"),
        NameObject("/A"): DictionaryObject({
            NameObject("/S"): NameObject("/JavaScript"),
            NameObject("/JS"): TextStringObject("app.alert('nested');"),
        }),
    })
    parent_field = DictionaryObject({
        NameObject("/FT"): NameObject("/Btn"),
        NameObject("/T"): TextStringObject("GroupBtn"),
        NameObject("/Kids"): ArrayObject([w._add_object(kid_widget)]),
    })
    w._root_object[NameObject("/AcroForm")] = DictionaryObject({
        NameObject("/Fields"): ArrayObject([w._add_object(parent_field)]),
    })
    nested_pdf = tmp_path / "nested_kids.pdf"
    clean_pdf = tmp_path / "clean_kids.pdf"
    with open(nested_pdf, "wb") as f:
        w.write(f)

    pre = pdf_mod.audit_pdf_metadata(str(nested_pdf))
    assert "/JavaScript" in pre["risk_flags"]
    assert pdf_mod.scrub_pdf_metadata(str(nested_pdf), str(clean_pdf)) is True
    post = pdf_mod.audit_pdf_metadata(str(clean_pdf))
    assert "/JavaScript" not in post["risk_flags"]

    sub_dir = tmp_path / "dir_not_pdf"
    sub_dir.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        pdf_mod.audit_pdf_metadata(str(sub_dir))

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(
            os,
            "lstat",
            lambda _p: SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_file_attributes=0,
                st_size=100,
                st_dev=111222,
                st_ino=333444,
            ),
        )
        with pytest.raises(ValueError, match="TOCTOU"):
            pdf_mod.scrub_pdf_metadata(str(clean_pdf), str(tmp_path / "out_toctou.pdf"))


def test_cycle_489_auth_kv_compound_arabic_rtl_hreflang_empty_h1_and_acroform_direct_js(tmp_path: Path) -> None:
    """Verify auth= redaction, Arabic dir='rtl' / hreflang / empty-H1 SEO checks, and deep AcroForm direct /JS scrub."""
    import importlib
    import pytest

    pytest.importorskip("bs4")
    seo_mod = importlib.import_module("06_web_scraping_leads.meta_seo_auditor")
    pdf_mod = importlib.import_module("05_pdf_document_tools.pdf_metadata_scrubber")
    port_mod = importlib.import_module("02_cybersecurity_recon.port_vulnerability_scanner")

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "auth=AuthSecret99 app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd"
    )
    for fn, tag in (
        (seo_mod._redact_sensitive, "[REDACTED-CREDENTIAL]"),
        (port_mod.redact_public_ips, "[REDACTED-SECRET]"),
    ):
        cleaned = fn(sample)
        assert fn(cleaned) == cleaned
        for kept in ("non-secret=keepme", "non-token=safe", "non-password=keep", "non-auth=keep"):
            assert kept in cleaned
        for leak in ("AuthSecret99", "HyphenTok88", "secretVal99", "203.0.113.77"):
            assert leak not in cleaned
        assert f"auth={tag}" in cleaned
        assert f"helper-[REDACTED-IP]-token={tag}" in cleaned

    ar_html = (
        '<!DOCTYPE html><html lang="ar"><head>'
        '<title>دليل الأمان وتحسين محركات البحث الكامل</title>'
        '<meta name="description" content="دليل تقني متكامل لتحسين ظهور المستودعات والمشاريع العربية في نتائج البحث.">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta property="og:title" content="دليل الأمان">'
        '<meta property="og:image" content="https://example.org/banner.png">'
        '<link rel="canonical" href="https://example.org/ar/">'
        '<link rel="alternate" hreflang="ar" href="https://example.org/ar/">'
        '<link rel="alternate" hreflang="en" href="https://example.org/en/">'
        '</head><body><h1>   </h1></body></html>'
    )
    bad_seo = seo_mod.audit_html_seo(ar_html)
    assert any("dir='rtl'" in w for w in bad_seo["warnings"])
    assert bad_seo["headings"]["h1"] == []
    assert any("Missing <h1>" in w for w in bad_seo["warnings"])
    assert {"hreflang": "ar", "href": "https://example.org/ar/"} in bad_seo["hreflang_links"]
    assert {"hreflang": "en", "href": "https://example.org/en/"} in bad_seo["hreflang_links"]

    good_seo = seo_mod.audit_html_seo(
        ar_html.replace('<html lang="ar">', '<html lang="ar" dir="rtl">').replace("<h1>   </h1>", "<h1>دليل الأمان</h1>")
    )
    assert not any("dir='rtl'" in w for w in good_seo["warnings"])
    assert good_seo["headings"]["h1"] == ["دليل الأمان"]

    pypdf = pytest.importorskip("pypdf")
    from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

    w = pypdf.PdfWriter()
    w.add_blank_page(width=200, height=200)
    node: DictionaryObject = DictionaryObject({
        NameObject("/FT"): NameObject("/Btn"),
        NameObject("/T"): TextStringObject("DirectJsLeaf"),
        NameObject("/JS"): TextStringObject("app.alert('direct_js');"),
        NameObject("/AA"): DictionaryObject({
            NameObject("/E"): DictionaryObject({
                NameObject("/S"): NameObject("/Launch"),
                NameObject("/F"): TextStringObject("cmd.exe"),
            }),
        }),
    })
    for level in range(6):
        node = DictionaryObject({
            NameObject("/T"): TextStringObject(f"Group{level}"),
            NameObject("/Kids"): ArrayObject([w._add_object(node)]),
        })
    w._root_object[NameObject("/AcroForm")] = DictionaryObject({
        NameObject("/Fields"): ArrayObject([w._add_object(node)]),
    })
    deep_pdf = tmp_path / "deep_direct_js.pdf"
    clean_pdf = tmp_path / "clean_direct_js.pdf"
    with open(deep_pdf, "wb") as f:
        w.write(f)

    pre = pdf_mod.audit_pdf_metadata(str(deep_pdf))
    assert "/JS" in pre["risk_flags"]
    assert "/AA" in pre["risk_flags"]
    assert pdf_mod.scrub_pdf_metadata(str(deep_pdf), str(clean_pdf)) is True
    post = pdf_mod.audit_pdf_metadata(str(clean_pdf))
    assert post["risk_flags"] == []


def test_cycle_520_query_amp_redaction_leads_dmarc_rua_and_http_header_flags(monkeypatch) -> None:
    import importlib

    port_mod = importlib.import_module("02_cybersecurity_recon.port_vulnerability_scanner")
    http_mod = importlib.import_module("03_network_protocols.http_latency_monitor")
    smtp_mod = importlib.import_module("03_network_protocols.smtp_deliverability_checker")
    seo_mod = importlib.import_module("06_web_scraping_leads.meta_seo_auditor")
    lead_mod = importlib.import_module("06_web_scraping_leads.lead_contact_extractor")

    # 1. URL query secret scrubbing stops at '&' across recon/protocol/SEO modules while preserving non-auth=keep
    url_sample = "https://example.org/cb?token=secVal99&next=dashboard&non-auth=keep&auth=RealAuth77"
    for fn in (
        port_mod.redact_public_ips,
        http_mod._redact_sensitive,
        smtp_mod.redact_public_ips,
        seo_mod._redact_sensitive,
    ):
        scrubbed = fn(url_sample)
        assert "secVal99" not in scrubbed
        assert "RealAuth77" not in scrubbed
        assert "&next=dashboard&non-auth=keep&auth=[REDACTED" in scrubbed
        assert "[REDACTED" in fn("Bearer tokBearer99&keep=1")
        assert "&keep=1" in fn("Bearer tokBearer99&keep=1")

    # 2. HTTP header weakness flags (X-Frame-Options ALLOWALL, X-Content-Type-Options invalid, CORS null)
    hdrs = http_mod.audit_response_headers(
        "HTTP/1.1 200 OK\r\n"
        "X-Frame-Options: ALLOWALL\r\n"
        "X-Content-Type-Options: sniff\r\n"
        "Access-Control-Allow-Origin: null\r\n\r\n"
    )
    assert hdrs["xfo_weak"] is True
    assert hdrs["xcto_weak"] is True
    assert hdrs["cors_null_origin"] is True

    # 3. SMTP DMARC rua= uses tag-boundary matching and multi-chunk TXT quote joining
    monkeypatch.setattr(
        smtp_mod,
        "query_txt_record",
        lambda name: (
            ["v=dmarc1; p=reject; x-rua=mailto:fake@example.org"]
            if name.startswith("_dmarc.")
            else (["v=spf1 ip4:198.51.100.1 -all"] if not name.startswith("_mta-sts.") else [])
        ),
    )
    smtp_res = smtp_mod.check_spf_dmarc("example.org")
    assert any("rua=" in w for w in smtp_res["dmarc_warnings"])

    # 4. Lead extractor filters package versions (react@18.2.0) and normalizes Arabic numerals for phones
    html_sample = (
        '<html><body><p>CDN react@18.2.0 icon@1.0.woff2 '
        'Contact support@sales-corp.org or CEO ahmed@sales-corp.org '
        'Phone: ٠١٠١٢٣٤٥٦٧٨</p></body></html>'
    )
    extracted = lead_mod.extract_contacts_from_html(html_sample, "https://sales-corp.org")
    assert extracted["emails"] == ["ahmed@sales-corp.org", "support@sales-corp.org"]
    assert "01012345678" in extracted["phones"]








