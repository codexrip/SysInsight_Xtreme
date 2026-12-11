# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import os, subprocess, time
import psutil, pytest
import fakesys
import native_bench as NB
from sensor_engine import SensorEngine


@pytest.fixture(scope="module")
def binary(tmp_path_factory):
    os.environ["XDG_CACHE_HOME"] = str(tmp_path_factory.mktemp("cache"))
    return NB.ensure_binary()


@pytest.fixture(autouse=True)
def clean_native_history():
    """Other test modules (GUI smoke) also save benchmark history to the shared test DB."""
    import tracker as T
    with T.db() as c:
        c.execute("DELETE FROM benchmark_history WHERE component LIKE 'native_%'")
    yield


def eng(tmp_path, **kw):
    fakesys.build(str(tmp_path), **kw)
    return SensorEngine(0.5, sysroot=str(tmp_path))


def leftovers():
    return [p for p in psutil.process_iter(["name"]) if p.info["name"] and p.info["name"].startswith("sibench")]


def test_build_is_cached_and_self_tested(binary):
    assert binary["built"] and "-march=native" in binary["flags"] or binary["flags"] in ("-O3", "-O2")
    again = NB.ensure_binary()
    assert again["path"] == binary["path"] and again["built"] is False
    r = subprocess.run([binary["path"], "--selftest"], capture_output=True, text=True)
    assert '"sha256":true' in r.stdout and r.returncode == 0


def test_no_compiler_gives_actionable_error(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path)); monkeypatch.setattr(NB, "_compiler", lambda: None)
    with pytest.raises(NB.BenchError, match="build-essential"):
        NB.ensure_binary()


def test_suite_results_and_history_comparison(binary, tmp_path):
    def go():
        r = NB.NativeRun("suite", seconds=0.15, threads=2, mem_mb=16, engine=eng(tmp_path), binary=binary)
        assert r.start(); r.join(60); return r
    r1 = go(); res = r1.result
    assert r1.state == "done" and len(res["tests"]) == 5 and res["first_run"] is True
    t = {x["name"]: x for x in res["tests"]}
    assert t["int_alu"]["single"] > 100 and t["fp_vector"]["single"] > t["fp64"]["single"] * 0.3 and t["sha256"]["single"] > 20
    assert t["sha256"]["multi"] > 0 and 0.5 < t["int_alu"]["scaling"] < 4.5
    m = res["memory"]
    assert m["read_single_gbs"] > 1 and m["write_single_gbs"] > 1 and m["copy_single_gbs"] > 1
    ls = res["latency_summary"]
    assert 0 < ls["l1_ns"] < ls["dram_ns"]
    assert res["max_temp"] == 61.0 and res["compiler"]
    r2 = go(); res2 = r2.result
    assert res2["first_run"] is False and res2["tests"][0]["single_cmp"]["vs_last_pct"] is not None
    assert 20 < res2["index_vs_best"] < 400                       # noisy short runs, but sane
    assert not leftovers()


def test_only_filter(binary, tmp_path):
    r = NB.NativeRun("suite", seconds=0.1, threads=1, mem_mb=16, only="sha256", engine=eng(tmp_path), binary=binary)
    assert r.start(); r.join(30)
    assert [x["name"] for x in r.result["tests"]] == ["sha256"] and r.result["memory"] is None


def test_stability_clean_pass(binary, tmp_path):
    r = NB.NativeRun("stability", stability_s=3, threads=2, mem_mb=64, engine=eng(tmp_path), binary=binary)
    assert r.start(); r.join(30)
    assert r.state == "done" and r.result["errors_total"] == 0 and r.result["grade"] == "A" and r.result["status"] == "PASSED"
    assert r.result["units"] > 10 and len(r.result["series"]) >= 2
    assert not leftovers()


def test_stability_detects_injected_corruption(binary, tmp_path, monkeypatch):
    monkeypatch.setenv("SIBENCH_INJECT_FAULT", "1")
    r = NB.NativeRun("stability", stability_s=2, threads=2, mem_mb=64, engine=eng(tmp_path), binary=binary)
    assert r.start(); r.join(30)
    assert r.result["errors_total"] >= 1 and r.result["grade"] == "F" and r.result["status"] == "FAILED"
    assert "unstable" in r.result["verdict"] or "failing" in r.result["verdict"]


def test_stability_aborts_when_hot_and_kills_child(binary, tmp_path):
    r = NB.NativeRun("stability", stability_s=30, threads=2, mem_mb=64, abort_temp=95, engine=eng(tmp_path, cpu_temp=97000), binary=binary)
    assert r.start(); r.join(20)
    assert r.state == "aborted" and "97" in r.reason and r.result["status"].startswith("STOPPED")
    time.sleep(0.3); assert not leftovers()


def test_user_stop_returns_partial_result(binary, tmp_path):
    r = NB.NativeRun("stability", stability_s=60, threads=2, mem_mb=64, engine=eng(tmp_path), binary=binary)
    assert r.start(); time.sleep(2.2); r.stop(); r.join(20)
    assert r.state == "done" and r.result["stopped_early"] is True and r.result["seconds"] < 10
    time.sleep(0.3); assert not leftovers()


def test_stability_refuses_without_sensor_or_on_low_battery(binary, tmp_path):
    r = NB.NativeRun("stability", stability_s=5, engine=SensorEngine(0.5, sysroot=str(tmp_path)), binary=binary)
    assert r.start() is False and "temperature sensor" in r.reason
    fakesys.build(str(tmp_path)); fakesys.w(str(tmp_path), "class/power_supply/BAT0/status", "Discharging")
    fakesys.w(str(tmp_path), "class/power_supply/BAT0/capacity", 10)
    r = NB.NativeRun("stability", stability_s=5, engine=SensorEngine(0.5, sysroot=str(tmp_path)), binary=binary)
    assert r.start() is False and "Battery" in r.reason and not leftovers()


def test_latency_summary_finds_cache_edges():
    lat = [{"size_kb": k, "ns": n} for k, n in [(16, 1.8), (32, 2.0), (256, 4.9), (1024, 7), (2048, 12.7), (8192, 35), (16384, 110), (65536, 128)]]
    s = NB.latency_summary(lat)
    assert s["l1_ns"] == 1.8 and s["dram_ns"] == 128 and [e["after_kb"] for e in s["edges"]] == [32, 1024, 2048, 8192]


def test_verdict_throttling_and_pass():
    base = {"errors_total": 0, "units": 100, "seconds": 60, "errors": {}}
    assert NB.stability_verdict({**base, "rate_first": 100, "rate_last": 70}, 90, 3)["grade"] == "C"
    assert NB.stability_verdict({**base, "seconds": 5, "rate_first": 100, "rate_last": 70}, 90, 3)["grade"] == "A"   # too short to judge
    assert NB.stability_verdict({**base, "rate_first": 100, "rate_last": 98}, 70, 0)["grade"] == "A"
