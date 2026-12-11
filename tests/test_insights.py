# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import random, time
import insights_engine as I
import fakesys, sensor_engine as SE


def synth(days=14, creep=0.0, hot=False, fan0=False, thr=False, mem=70.0, step=60):
    now = time.time(); rows = []; random.seed(1)
    t = now - days * 86400
    while t < now:
        d = (t - (now - days * 86400)) / 86400
        idle = random.random() < 0.8
        temp = 45 + creep * d / days * 1.0 + (0 if idle else 32) + random.uniform(-1, 1)
        rows.append({"ts": t, "cpu_pct": 5 if idle else 80, "max_temp_c": temp + (45 if hot and now - t < 3600 * 3 else 0),
                     "fan_rpm": 0 if (fan0 and not idle) else 2500, "mem_pct": mem, "throttled": 1 if thr and now - t < 3600 else 0})
        t += step
    return rows, now


def titles(f): return [x["title"] for x in f]


def test_healthy_history_is_ok():
    rows, now = synth(); f = I.trend_findings(rows, now)
    assert f[0]["severity"] == "ok"


def test_idle_temp_creep_detected():
    rows, now = synth(creep=12); f = I.trend_findings(rows, now)
    assert any("Idle CPU temperature is up" in t for t in titles(f))


def test_dead_fan_detected_and_high_first():
    rows, now = synth(fan0=True, thr=True); f = I.trend_findings(rows, now)
    assert f[0]["severity"] == "high" and "0 RPM" in f[0]["title"]
    assert any("throttling" in t for t in titles(f))


def test_hot_minutes_use_real_sample_spacing():
    rows, now = synth(hot=True, step=60); f = I.trend_findings(rows, now)
    m = next(x for x in f if "minutes above 85" in x["title"])
    assert 150 < float(m["title"].split("spent ")[1].split(" ")[0]) < 200      # 3 h of hot samples at 60 s spacing


def test_memory_pressure_and_battery():
    rows, now = synth(mem=95); f = I.trend_findings(rows, now, batt_health=33.0)
    assert any("Memory was above 90%" in t for t in titles(f)) and any("Battery is worn out" in t for t in titles(f))


def test_why_slow_ranks_dead_fan_first():
    r = I.why_slow({"cpu_temp": 88, "fan_cpu": 0, "cpu_mhz": 1200, "cpu_mhz_max": 3600, "cpu_total": 90, "ncpu": 8,
                    "apps": [("chrome", 70.0, 3 << 30), ("code", 10.0, 1 << 30)], "mem_pct": 50, "load1": 3})
    assert r["reasons"][0]["title"].startswith("The CPU fan is not spinning")
    assert any("chrome" in x["title"] for x in r["reasons"])


def test_why_slow_nothing_wrong():
    r = I.why_slow({"cpu_temp": 45, "fan_cpu": 2000, "cpu_total": 5, "ncpu": 8, "apps": [], "mem_pct": 40})
    assert r["reasons"] == [] and "Nothing" in r["headline"]


def test_gather_context_with_fake_sensors(tmp_path):
    fakesys.build(str(tmp_path)); e = SE.SensorEngine(0.5, sysroot=str(tmp_path))
    c = I.gather_context(e)
    assert c["cpu_temp"] == 61.0 and c["fan_cpu"] == 2400 and c["ncpu"] >= 1 and isinstance(c["apps"], list)
