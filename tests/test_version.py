# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_version_has_one_source_and_is_not_hardcoded_elsewhere():
    import version
    assert re.fullmatch(r"\d+\.\d+\.\d+", version.VERSION)
    for name in ("ui.py", "report.py", "main.py", "install.sh"):
        text = (ROOT / name).read_text()
        shown = re.findall(r"SysInsight Extreme v\d+\.\d+\.\d+", text)
        assert not shown, f"{name} hard-codes a version: {shown}"
    assert "version.py" in (ROOT / "packaging" / "build-deb.sh").read_text()
    assert "version.py" in (ROOT / "Makefile").read_text()


def test_cli_version_reports_version_and_location():
    import version
    out = subprocess.run([sys.executable, str(ROOT / "main.py"), "--version"], capture_output=True, text=True).stdout
    assert version.VERSION in out and "running from" in out


def test_window_title_uses_version(monkeypatch):
    src = (ROOT / "ui.py").read_text()
    assert 'setWindowTitle(f"SysInsight Extreme v{VERSION}")' in src
