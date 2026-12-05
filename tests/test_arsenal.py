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
