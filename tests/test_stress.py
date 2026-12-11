# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import os, time, psutil
import fakesys
from sensor_engine import SensorEngine
import stress_lab as S
import tracker as T


def children():
    return [p for p in psutil.Process().children(recursive=True) if "-c" in p.cmdline() or "stress-ng" in " ".join(p.cmdline())]


def test_refuses_without_cpu_sensor(tmp_path):
    e = SensorEngine(0.5, sysroot=str(tmp_path))            # empty tree: no sensors at all
    r = S.StressRun("cpu", 5, engine=e)
    assert r.start() is False and r.state == "error" and "temperature sensor" in r.reason
    assert not children()


def test_aborts_and_kills_everything_when_too_hot(tmp_path):
    fakesys.build(str(tmp_path), cpu_temp=97000)
    r = S.StressRun("cpu", 30, abort_temp=95, engine=SensorEngine(0.5, sysroot=str(tmp_path)))
    assert r.start(); r.join(15)
    assert r.state == "aborted" and "CPU reached 97" in r.reason
    assert r.result["grade"] == "F" or r.result["cooling_score"] <= 20
    time.sleep(0.3); assert not children()                   # no leftover burner processes


def test_normal_run_scores_and_saves(tmp_path):
    fakesys.build(str(tmp_path), cpu_temp=64000)
    r = S.StressRun("cpu", 4, abort_temp=95, engine=SensorEngine(0.5, sysroot=str(tmp_path)))
    assert r.start(); r.join(20)
    assert r.state == "done" and r.result["max_temp"] == 64.0
    assert r.result["cooling_score"] > 80 and r.result["grade"] in "AB"
    assert T.stress_history(1)[0]["kind"] == "cpu"
    time.sleep(0.3); assert not children()


def test_user_stop_is_clean(tmp_path):
    fakesys.build(str(tmp_path))
    r = S.StressRun("cpu", 60, engine=SensorEngine(0.5, sysroot=str(tmp_path)))
    assert r.start(); time.sleep(1.5); r.stop(); r.join(10)
    assert r.state == "done" and r.result["stopped_early"] is True
    time.sleep(0.3); assert not children()


def test_low_battery_blocks_start(tmp_path):
    fakesys.build(str(tmp_path)); fakesys.w(str(tmp_path), "class/power_supply/BAT0/status", "Discharging")
    fakesys.w(str(tmp_path), "class/power_supply/BAT0/capacity", 12)
    r = S.StressRun("cpu", 5, engine=SensorEngine(0.5, sysroot=str(tmp_path)))
    assert r.start() is False and "Battery" in r.reason


def test_cooling_score_orders_sensibly():
    assert S.cooling_score(65, 100, 0) > S.cooling_score(85, 95, 0) > S.cooling_score(97, 60, 8)
