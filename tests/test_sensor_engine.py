# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fakesys
from sensor_engine import SensorEngine


def mk(tmp_path, **kw):
    fakesys.build(str(tmp_path), **kw)
    return SensorEngine(0.5, sysroot=str(tmp_path))


def by(e, label, group=None):
    for s in e.snapshot():
        if s["label"] == label and (group is None or group in s["group"]):
            return s
    raise KeyError(label)


def test_reads_m6800_like_sensors(tmp_path):
    e = mk(tmp_path); e.poll_once()
    m = e.metrics()
    assert m["cpu_temp"] == 61.0                      # Package id 0 wins over per-core and dell_smm
    assert m["gpu_temp"] == 55.0
    assert m["fan_cpu"] == 2400 and m["fan_gpu"] == 0
    assert m["ssd_temp"] == 41.0                      # hottest NVMe
    assert m["batt_health"] == round(2981000 / 9000000 * 100, 10) or abs(m["batt_health"] - 33.12) < 0.05
    assert m["throttle"] == 4 * 3                     # 4 cpus x (2 core + 1 package)
    assert m["battery_pct"] == 78
    assert abs(m["batt_watts"] - 17.7) < 0.01


def test_duplicate_chips_and_bad_values(tmp_path):
    e = mk(tmp_path); e.poll_once()
    groups = {s["group"] for s in e.snapshot()}
    assert "NVMe drive" in groups and "NVMe drive #2" in groups
    assert not any("broken" in g for g in groups)     # garbage / absurd temps skipped
    assert not any(s["label"] == "Charge cycles" for s in e.snapshot())   # cycle_count 0 == not reported


def test_gpu_sleep_is_never_woken(tmp_path):
    e = mk(tmp_path, gpu_awake=False); e.poll_once()
    labels = {s["label"] for s in e.snapshot()}
    assert "GPU load" not in labels and "Powered on (0 = sleeping)" in labels
    assert by(e, "Powered on (0 = sleeping)")["cur"] == 0.0


def test_gpu_awake_values(tmp_path):
    e = mk(tmp_path); e.poll_once()
    assert by(e, "GPU load")["cur"] == 37 and by(e, "GPU core clock")["cur"] == 600
    assert by(e, "VRAM used")["cur"] == 512 and abs(by(e, "VRAM used (%)")["cur"] - 12.5) < 0.01


def test_min_max_avg_and_reset(tmp_path):
    e = mk(tmp_path)
    for t in (61000, 70000, 55000):
        fakesys.build(str(tmp_path), cpu_temp=t); e.poll_once()
    s = by(e, "Package id 0")
    assert (s["min"], s["max"], s["cur"]) == (55.0, 70.0, 55.0) and abs(s["avg"] - 62.0) < 0.01
    e.reset_minmax()
    s = by(e, "Package id 0")
    assert s["min"] == s["max"] == 55.0


def test_rapl_watts_and_wraparound(tmp_path):
    e = mk(tmp_path, rapl_uj=1_000_000); t = time.time(); e.poll_once(t)
    fakesys.build(str(tmp_path), rapl_uj=16_000_000); e.poll_once(t + 1)
    assert abs(by(e, "CPU package power")["cur"] - 15.0) < 0.01
    fakesys.build(str(tmp_path), rapl_uj=500_000); e.poll_once(t + 2)      # counter wrapped
    assert 0 < by(e, "CPU package power")["cur"] < 300


def test_rapl_permission_denied_is_reported_not_fatal(tmp_path):
    if os.geteuid() == 0:
        import pytest; pytest.skip("root can read everything")
    e = mk(tmp_path); os.chmod(tmp_path / "class/powercap/intel-rapl:0/energy_uj", 0)
    e.poll_once(); assert "rapl" in e.issues


def test_one_broken_plugin_does_not_stop_others(tmp_path):
    e = mk(tmp_path)
    class Boom:
        name = "boom"
        def read(self, now): raise RuntimeError("x")
    e.plugins.insert(0, Boom()); e.poll_once()
    assert e.metrics().get("cpu_temp") == 61.0 and "plugin:boom" in e.issues


def test_csv_logging(tmp_path):
    e = mk(tmp_path); e.poll_once()
    out = tmp_path / "log.csv"; e.csv_start(str(out))
    e.poll_once(); e.poll_once(); e.csv_stop()
    lines = out.read_text().splitlines()
    assert len(lines) == 3 and lines[0].startswith("Date,Time,") and "Package id 0 [°C]" in lines[0]
    assert len(lines[1].split(",")) == len(lines[0].split(","))


def test_background_thread_polls_and_stops(tmp_path):
    e = mk(tmp_path); e.set_interval(0.25); e.start(); time.sleep(1.2); e.stop()
    assert e.polls >= 3 and len(e.history("hwmon:coretemp:temp1")) >= 3


def test_stale_sensor_not_used_in_metrics(tmp_path):
    e = mk(tmp_path); e.poll_once(); e._meta["hwmon:dell_smm:fan1"]["seen"] = time.time() - 600
    assert "fan_cpu" not in e.metrics()
