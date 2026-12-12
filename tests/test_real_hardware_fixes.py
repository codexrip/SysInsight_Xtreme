# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
"""Regression tests for problems found in the first real-hardware report (Dell Precision M6800, Urdu locale)."""
import json

import collectors as C
import health_engine as H
import report as R


def test_zram_and_loop_are_not_physical_drives(monkeypatch):
    fake = {"blockdevices": [
        {"name": "sda", "size": "119G", "type": "disk", "model": "SAMSUNG SSD", "rota": False, "tran": "sata", "serial": "X"},
        {"name": "zram0", "size": "3.8G", "type": "disk", "model": None, "rota": False, "tran": None, "serial": None},
        {"name": "loop3", "size": "1G", "type": "loop", "model": None, "rota": False, "tran": None, "serial": None}]}
    monkeypatch.setattr(C, "run", lambda *a, **k: json.dumps(fake))
    names = [r[0] for r in C.block_devices()]
    assert names == ["sda"]


def test_commands_run_in_c_locale(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw.get("env") or {})

        class R_:
            stdout, stderr = "ok", ""
        return R_()
    monkeypatch.setattr(C.subprocess, "run", fake_run)
    monkeypatch.setenv("LC_ALL", "ur_PK.UTF-8")
    assert C.run(["true"]) == "ok"
    assert seen["LC_ALL"] == "C" and seen["LANGUAGE"] == "C"


def test_repeated_kernel_message_counts_once():
    k = [f"Dec 12 12:16:{i:02d} host kernel: i915 0000:00:02.0: [drm] *ERROR* Atomic update failure on pipe A (start={i} end={i+1})"
         for i in range(15)]
    assert len(H._distinct_kernel_errors(k)) == 1
    k2 = k + ["Dec 12 12:20:00 host kernel: ata1: failed command: READ FPDMA QUEUED"]
    assert len(H._distinct_kernel_errors(k2)) == 2


def test_native_benchmark_rows_show_an_engine():
    row = {"component": "native_sha256_single", "details": {}}
    assert "native engine" in R._bench_engine(row)
    assert R._bench_engine({"component": "GPU", "details": {"engine": "glmark2", "validity": "Valid"}}) == "glmark2 (Valid)"
