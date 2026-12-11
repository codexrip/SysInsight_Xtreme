# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import os, re, subprocess, sys, types
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import privileged_helper as PH
import main as M


def test_helper_rejects_unknown_action_and_bad_devices():
    assert not PH.execute_action("rm_rf")["ok"]
    for bad in ("/dev/sda; reboot", "/etc/shadow", "/dev/../etc/passwd", "sda", "/dev/sda1/../x", ""):
        assert not PH.execute_action("smartctl_info", bad)["ok"], bad
    for good in ("/dev/sda", "/dev/nvme0n1", "/dev/mmcblk0"):
        assert PH.DEVICE_RE.match(good)


def test_helper_untrusted_when_writable(monkeypatch, tmp_path):
    f = tmp_path / "helper"; f.write_text("#!/bin/sh\n"); f.chmod(0o666)
    monkeypatch.setattr(PH, "INSTALLED_HELPER", str(f))
    assert not PH._helper_trusted()          # world-writable -> never pkexec'd
    monkeypatch.setattr(PH, "INSTALLED_HELPER", str(tmp_path / "missing"))
    assert not PH._helper_trusted()
    r = PH._pkexec_call(["--action", "ss_ports"])
    assert not r["ok"]


def test_root_mode_refused_from_unpacked_folder(capsys, monkeypatch):
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(AssertionError('must not exec')))
    args = types.SimpleNamespace(root=True)
    M._maybe_root_mode(args)                 # must return, not exec anything
    assert "installed" in capsys.readouterr().err


def test_trusted_root_file_checks(tmp_path):
    f = tmp_path / "x"; f.write_text("a"); f.chmod(0o666)
    assert not M._trusted_root_file(str(f))   # world-writable file
    f.chmod(0o644); tmp_path.chmod(0o777)
    assert not M._trusted_root_file(str(f))   # world-writable parent dir


def test_no_single_ampersand_in_tab_labels():
    src = open(os.path.join(ROOT, "ui.py")).read()
    for m in re.finditer(r'addTab\([^\n]*?, "([^"\n]*)"', src):
        assert not re.search(r'(?<!&)&(?!&)', m.group(1)), m.group(1)


def test_no_predictable_tmp_runtime_dir_anywhere():
    for fn in ("main.py", "install.sh"):
        assert "sysinsight-runtime-0" not in open(os.path.join(ROOT, fn)).read()


def test_launcher_never_autoelevates():
    sh = open(os.path.join(ROOT, "install.sh")).read()
    launcher = sh[sh.index("# Install global launcher"):sh.index("# Install desktop menu")]
    assert "pkexec" not in launcher


def test_memfd_is_not_high():
    import collectors as C
    sev, why = C.assess("runc", "/memfd:runc_cloned:/proc/self/exe", "runc", "root", 0, False)
    assert sev in ("med", "medium", None) or sev != "high"


def test_internet_checks_are_off_by_default_and_contact_nobody(monkeypatch):
    import collectors as C, tracker as T, socket
    calls = []
    monkeypatch.setattr(C, "run", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: calls.append(a))
    assert T.get_settings()["allow_internet_checks"] is False
    r = C.net_connectivity_probe()
    assert r["disabled"] is True and r["internet_ok"] is None and calls == []      # no ping, no DNS


def test_internet_checks_work_when_user_opts_in(monkeypatch):
    import collectors as C, tracker as T
    T.save_settings({"allow_internet_checks": True})
    try:
        monkeypatch.setattr(C, "run", lambda cmd, *a, **k: "rtt min/avg/max/mdev = 1.0/2.5/4.0/0.5 ms" if cmd[0] == "ping" else "")
        monkeypatch.setattr(C.socket, "getaddrinfo", lambda *a, **k: [("x",)])
        r = C.net_connectivity_probe()
        assert not r.get("disabled") and r["internet_ok"] and r["internet_ping_ms"] == 2.5 and r["dns_ok"]
    finally:
        T.save_settings({"allow_internet_checks": False})


def test_no_network_libraries_or_telemetry_in_code():
    import re, glob
    banned = re.compile(r"^\s*(import|from)\s+(requests|urllib|http\.client|httpx|aiohttp|smtplib|ftplib|telnetlib|websocket)", re.M)
    for f in glob.glob(os.path.join(ROOT, "*.py")):
        assert not banned.search(open(f).read()), f
