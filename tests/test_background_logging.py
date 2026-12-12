# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
import tracker as T


def test_background_logging_is_off_by_default_and_opt_in(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert T.background_logging_enabled() is False
    assert not (tmp_path / "autostart").exists()          # nothing is created until the user opts in
    T.set_background_logging(True, start_now=False)
    f = tmp_path / "autostart" / "sysinsight-tracker.desktop"
    assert T.background_logging_enabled() and f.exists()
    txt = f.read_text()
    assert "--tracker" in txt and "main.py" in txt and "Exec=" in txt
    T.set_background_logging(False)
    assert not f.exists() and T.background_logging_enabled() is False


def test_enabling_twice_is_idempotent(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    T.set_background_logging(True, start_now=False)
    T.set_background_logging(True, start_now=False)
    assert len(list((tmp_path / "autostart").iterdir())) == 1
