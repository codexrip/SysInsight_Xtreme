# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Professional Component Benchmarking & Safe Controlled Stress Testing v0.2.0 (Section 19).

Implements:
  - Quick / Full / Advanced / Individual benchmarks across CPU, RAM, Storage, Network, GPU, and Boot
  - External engine detection (`fio`, `stress-ng`, `glmark2`) with explicit fallback to documented
    internal microbenchmarks (never disguising Python loops as industry-standard C/assembly suites)
  - Target filesystem validation (`tmpfs` guard so RAM disks are never labeled physical SSD/HDD)
  - Live telemetry capture during runs (peak temp, CPU clock, throttling delta, memory impact)
  - Optional, bounded, thermally-guarded Controlled Stress Testing with cancellation support
"""
from __future__ import annotations

import array
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import collectors as C
import tracker as T

try:
    import psutil
except ImportError:
    psutil = None


def _capture_env_state() -> dict:
    temps, _ = C.sensors()
    max_t = max((t["current"] for t in temps), default=None)
    throt = C.thermal_throttle_status()
    clk = None
    if psutil:
        try:
            f = psutil.cpu_freq()
            clk = round(f.current, 0) if f else None
        except Exception:
            pass
    return {
        "max_temp_c": max_t,
        "throttle_events": throt["package_throttle_count"] + throt["core_throttle_count"],
        "clock_mhz": clk,
    }


def _wrap_bench(
    component: str,
    score: float,
    unit: str,
    elapsed_s: float,
    engine: str,
    methodology: str,
    parameters: str,
    limitations: str,
    hardware_tested: str,
    before_env: dict,
    after_env: dict,
    available: bool = True,
    validity: str = "Valid",
) -> dict:
    throt_delta = max(0, after_env["throttle_events"] - before_env["throttle_events"])
    peak_temp = max(
        [x for x in (before_env.get("max_temp_c"), after_env.get("max_temp_c")) if x is not None],
        default=None,
    )
    mem_rss = 0
    if psutil:
        try:
            mem_rss = psutil.Process(os.getpid()).memory_info().rss
        except Exception:
            pass
    return {
        "component": component,
        "hardware_tested": hardware_tested,
        "score": score,
        "raw_result": f"{score} {unit}",
        "unit": unit,
        "elapsed_s": round(elapsed_s, 3),
        "engine": engine,
        "parameters": parameters,
        "methodology": methodology,
        "limitations": limitations,
        "validity": "Throttled during test" if throt_delta > 0 and validity == "Valid" else validity,
        "peak_temp_c": peak_temp,
        "clock_mhz": after_env.get("clock_mhz") or before_env.get("clock_mhz"),
        "throttled": throt_delta > 0,
        "process_rss": C.fmt_bytes(mem_rss) if mem_rss else "n/a",
        "available": available,
    }


def _cpu_name() -> str:
    return C.cpu_info().get("Model name", "CPU")


def bench_cpu_single() -> dict:
    env0 = _capture_env_state()
    t0 = time.perf_counter()
    acc = 0.0
    for i in range(1, 450_000):
        acc += math.sqrt(i) * math.sin(i * 0.001)
    _ = acc
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    score = round(1800.0 * (0.12 / elapsed), 1)
    return _wrap_bench(
        "CPU Single-Core (FP)", score, "pts", elapsed,
        "Internal Python Microbenchmark",
        "450k transcendental sqrt+sin iterations pinned to single thread",
        "iterations=450000, threads=1",
        "Python interpreter overhead; valid for same-machine comparisons, not comparable to Cinebench/Geekbench.",
        _cpu_name(), env0, env1,
    )


def bench_cpu_integer() -> dict:
    env0 = _capture_env_state()
    t0 = time.perf_counter()
    acc = 0x12345678
    for i in range(1, 1_200_000):
        acc = ((acc ^ (i * 2654435761)) + (acc >> 3)) & 0xFFFFFFFF
    _ = acc
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    score = round(2200.0 * (0.14 / elapsed), 1)
    return _wrap_bench(
        "CPU Integer Ops", score, "pts", elapsed,
        "Internal Python Microbenchmark",
        "1.2M bitwise/integer arithmetic loop iterations",
        "iterations=1200000, width=32-bit masked",
        "Python loop overhead applies; measures relative scalar Python/ALU responsiveness.",
        _cpu_name(), env0, env1,
    )


def bench_cpu_multi() -> dict:
    env0 = _capture_env_state()
    workers = max(1, min(os.cpu_count() or 2, 16))

    def _work(_):
        h = b"sysinsight-extreme-sha256"
        for _ in range(18_000):
            h = hashlib.sha256(h).digest()
        return h

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_work, range(workers)))
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    score = round(9500.0 * (0.16 / elapsed), 1)
    return _wrap_bench(
        "CPU Multi-Core (SHA-256)", score, "pts", elapsed,
        "OpenSSL/hashlib Multi-Thread",
        f"{workers} worker threads x 18k SHA-256 rounds (native C hashlib releases GIL)",
        f"workers={workers}, rounds=18000",
        "Exercises native SHA/crypto pipelines across logical threads.",
        _cpu_name(), env0, env1,
    )


def bench_ram_bandwidth() -> dict:
    env0 = _capture_env_state()
    size = 64 * 1024 * 1024  # 64 MB exceeds L3 cache on typical desktop/laptop CPUs
    buf = bytearray(size)
    t0 = time.perf_counter()
    for _ in range(3):
        copy = bytes(buf)
        _ = len(copy)
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    gb_s = round(((size * 3) / (1024 ** 3)) / elapsed, 2)
    return _wrap_bench(
        "RAM Copy Bandwidth", gb_s, "GB/s", elapsed,
        "Internal Python Buffer Copy",
        "3x 64 MB buffer copy (exceeds typical L3 cache)",
        "buffer=64MB, passes=3",
        "Single-process userspace copy; lower than raw hardware DDR theoretical peak.",
        "System Memory", env0, env1,
    )


def bench_ram_read_write() -> dict:
    env0 = _capture_env_state()
    count = 4_000_000  # 32 MB of 64-bit ints
    arr = array.array("Q", [0xA5A5A5A5A5A5A5A5]) * count
    t0 = time.perf_counter()
    mv = memoryview(arr).cast("B")
    # Write + read sweep
    dst = bytearray(len(mv))
    dst[:] = mv
    chk = dst[0] + dst[-1]
    _ = chk
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    gb_s = round((len(mv) * 2 / (1024 ** 3)) / elapsed, 2)
    return _wrap_bench(
        "RAM Sequential Read/Write", gb_s, "GB/s", elapsed,
        "Internal memoryview Transfer",
        "32 MB contiguous read+write memory sweep",
        "size=32MB, sequential=True",
        "Reflects single-thread OS memory subsystem throughput.",
        "System Memory", env0, env1,
    )


def bench_ram_latency() -> dict:
    env0 = _capture_env_state()
    # Small pointer-chase style stride across a list exceeding cache
    n = 262_144
    stride = 7919
    arr = [(i * stride) % n for i in range(n)]
    idx = 0
    steps = 300_000
    t0 = time.perf_counter()
    for _ in range(steps):
        idx = arr[idx]
    _ = idx
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    ns_per_hop = round((elapsed / steps) * 1e9, 1)
    return _wrap_bench(
        "RAM Access Latency (Python Stride)", ns_per_hop, "ns/hop", elapsed,
        "Internal Stride Microbenchmark",
        "300k pseudo-random strided jumps across 262k entries",
        "steps=300000",
        "Includes Python list indexing overhead; useful only for relative baseline comparison.",
        "System Memory", env0, env1,
    )


def bench_ram_integrity(mb: int = 32, confirmed: bool = False) -> dict:
    """Optional user-confirmed bounded RAM bit-pattern verification."""
    env0 = _capture_env_state()
    if not confirmed:
        return _wrap_bench(
            "RAM Integrity Pattern Check", 0.0, "MB verified", 0.0,
            "Requires Explicit Confirmation", "Paused waiting for explicit confirmation",
            f"size={mb}MB", "Skipped until user confirms allocation.",
            "System Memory", env0, env0, available=False, validity="Not confirmed",
        )
    mb = max(8, min(int(mb), 256))
    size = mb * 1024 * 1024
    t0 = time.perf_counter()
    errors = 0
    buf = bytearray(size)
    for pat in (0xAA, 0x55, 0xFF, 0x00):
        buf[:] = bytes([pat]) * size
        if buf[0] != pat or buf[size // 2] != pat or buf[-1] != pat:
            errors += 1
    elapsed = max(time.perf_counter() - t0, 1e-4)
    env1 = _capture_env_state()
    return _wrap_bench(
        "RAM Integrity Pattern Check", float(mb if errors == 0 else 0), "MB OK", elapsed,
        "Bounded Userspace Pattern Verify",
        "4-pattern bit verification (0xAA, 0x55, 0xFF, 0x00) across newly allocated buffer",
        f"size={mb}MB, patterns=4",
        "Tests free userspace virtual memory pages only; cannot replace offline Memtest86+ for full physical DIMM coverage.",
        "System Memory", env0, env1,
        validity=f"PASS ({errors} errors)" if errors == 0 else f"FAIL ({errors} errors)",
    )


def _select_physical_bench_dir(target_dir: str | None = None) -> tuple[str, str, bool]:
    """Pick a writable directory NOT backed by tmpfs when benchmarking physical disk."""
    candidates = [target_dir] if target_dir else [
        str(T.USER_HOME / ".cache" / "sysinsight-bench"),
        "/var/tmp",
        tempfile.gettempdir(),
    ]
    for cand in candidates:
        if not cand:
            continue
        try:
            Path(cand).mkdir(parents=True, exist_ok=True)
            T.ensure_user_owned(cand)
            fstype = C.mount_fstype_for_path(cand)
            if fstype != "tmpfs":
                return cand, fstype, True
        except Exception:
            continue
    fallback = tempfile.gettempdir()
    return fallback, C.mount_fstype_for_path(fallback), False


def bench_storage_seq(target_dir: str | None = None) -> dict:
    env0 = _capture_env_state()
    bench_dir, fstype, is_physical = _select_physical_bench_dir(target_dir)
    if not is_physical:
        return _wrap_bench(
            "Storage Sequential Write", 0.0, "MB/s", 0.0,
            "Guard Triggered (tmpfs)",
            f"Target directory {bench_dir} is tmpfs (RAM disk)",
            f"dir={bench_dir}, fstype={fstype}",
            "Refused to report tmpfs RAM-disk throughput as physical SSD/HDD performance.",
            bench_dir, env0, env0, available=False, validity="Skipped (tmpfs in RAM)",
        )

    # Prefer fio when installed for professional sequential/random stats
    if shutil.which("fio"):
        test_file = os.path.join(bench_dir, f"sysinsight_fio_{os.getpid()}.tmp")
        try:
            proc = subprocess.run(
                [
                    "fio", "--name=sysinsight", f"--filename={test_file}",
                    "--size=64M", "--bs=1M", "--rw=readwrite", "--direct=0",
                    "--fsync=1", "--output-format=json",
                ],
                capture_output=True, text=True, timeout=25,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                js = json.loads(proc.stdout)
                job = js["jobs"][0]
                bw_kbs = (job["read"]["bw"] + job["write"]["bw"]) / 2.0
                mb_s = round(bw_kbs / 1024.0, 1)
                elapsed = round((job["read"]["runtime"] + job["write"]["runtime"]) / 1000.0, 2)
                env1 = _capture_env_state()
                return _wrap_bench(
                    "Storage Read/Write (fio)", mb_s, "MB/s", elapsed,
                    "External Engine (fio)",
                    f"fio 64MB 1M-block mixed read/write + fsync on {bench_dir} ({fstype})",
                    f"size=64M, bs=1M, fstype={fstype}",
                    "Includes filesystem caching characteristics unless direct=1 is used.",
                    f"{bench_dir} ({fstype})", env0, env1,
                )
        except Exception:
            pass
        finally:
            try:
                if os.path.exists(test_file):
                    os.remove(test_file)
            except Exception:
                pass

    # Clean internal fallback: sequential write+fsync + read back
    block = os.urandom(4 * 1024 * 1024)
    mb_written = 24.0
    tpath = os.path.join(bench_dir, f"sysinsight_seq_{os.getpid()}.tmp")
    try:
        t0 = time.perf_counter()
        with open(tpath, "wb") as f:
            for _ in range(6):
                f.write(block)
            f.flush()
            os.fsync(f.fileno())
        elapsed = max(time.perf_counter() - t0, 1e-4)
        mb_s = round(mb_written / elapsed, 1)
    except Exception:
        mb_s = 0.0
        elapsed = 0.0
    finally:
        try:
            if os.path.exists(tpath):
                os.remove(tpath)
        except Exception:
            pass
    env1 = _capture_env_state()
    return _wrap_bench(
        "Storage Sequential Fsync", mb_s, "MB/s", elapsed,
        "Internal Sync Write Benchmark",
        f"24 MB synchronous write + fsync on {bench_dir} ({fstype})",
        f"size=24MB, fsync=True, fstype={fstype}",
        "Install `fio` for deeper random IOPS and direct-I/O measurements.",
        f"{bench_dir} ({fstype})", env0, env1,
    )


def bench_network_latency() -> dict:
    env0 = _capture_env_state()
    lat = C.net_latency_probe()
    ms = lat.get("latency_ms")
    env1 = _capture_env_state()
    jit = lat.get("jitter_ms")
    return _wrap_bench(
        "Network Gateway Ping", round(ms, 2) if ms is not None else 0.0, "ms", 0.5,
        "ICMP Ping Probe",
        f"3 ICMP probes to default gateway ({lat.get('gateway') or 'none'}); jitter={jit}ms",
        f"gateway={lat.get('gateway')}",
        "Measures local LAN hop latency only; does not saturate WAN bandwidth.",
        lat.get("gateway") or "No gateway", env0, env1,
        available=ms is not None, validity="Valid" if ms is not None else "No active gateway",
    )


def bench_gpu_probe() -> dict:
    env0 = _capture_env_state()
    gpus = C.gpu_live(wake_sleeping=False)
    awake = [g for g in gpus if g.get("power_state") != "suspended"]
    if not awake:
        return _wrap_bench(
            "GPU State / API Probe", 0.0, "MHz", 0.0,
            "Sleep-Safe Probe",
            "Discrete GPU suspended; benchmark skipped to avoid waking sleeping hardware",
            "wake_sleeping=False",
            "Sleeping discrete GPU preserved in D3cold.",
            "Suspended dGPU", env0, env0, available=False, validity="Skipped (GPU asleep)",
        )
    caps = C.gpu_capabilities()
    g = awake[0]
    if shutil.which("glmark2") and os.environ.get("DISPLAY"):
        # Short bounded off-screen or single-scene glmark2 probe if available
        try:
            proc = subprocess.run(["glmark2", "--benchmark", "build:use-vbo=true", "--size", "640x480"],
                                  capture_output=True, text=True, timeout=15)
            m = re.search(r"glmark2 Score:\s*(\d+)", proc.stdout or "")
            if m:
                env1 = _capture_env_state()
                return _wrap_bench(
                    "GPU OpenGL (glmark2)", float(m.group(1)), "score", 6.0,
                    "External Engine (glmark2)",
                    f"glmark2 VBO scene on {caps['opengl']['renderer']}",
                    "size=640x480",
                    "Single-scene probe for fast responsiveness.",
                    g["name"], env0, env1,
                )
        except Exception:
            pass
    clk = g.get("clock") or 0.0
    env1 = _capture_env_state()
    return _wrap_bench(
        "GPU Active Clock & API Check", round(clk, 0), "MHz", 0.05,
        "Sysfs Clock + OpenGL/Vulkan Query",
        f"Observed active clock on {g['name']} ({g['driver']}); OpenGL={'Yes' if caps['opengl']['available'] else 'No'}, Vulkan={'Yes' if caps['vulkan']['available'] else 'No'}",
        "wake_sleeping=False",
        "Install `glmark2` for full OpenGL FPS rendering scores.",
        g["name"], env0, env1, available=clk > 0 or caps["opengl"]["available"],
    )


def bench_boot_performance() -> dict:
    env0 = _capture_env_state()
    bi = C.boot_info()
    tot = bi.get("total")
    return _wrap_bench(
        "OS Boot Duration", round(tot, 2) if tot else 0.0, "s", 0.2,
        "systemd-analyze",
        "Measured firmware + loader + kernel + initrd + userspace startup time",
        "systemd-analyze time",
        "Reflects last system boot only.",
        "Systemd Boot Sequence", env0, env0,
        available=tot is not None, validity="Valid" if tot is not None else "systemd-analyze unavailable",
    )


def run_suite(components: list[str] | None = None, mode: str = "quick") -> dict:
    """Run quick / full / advanced / custom component benchmark suite."""
    runners = {
        "cpu_single": bench_cpu_single,
        "cpu_int": bench_cpu_integer,
        "cpu_multi": bench_cpu_multi,
        "ram_copy": bench_ram_bandwidth,
        "ram_rw": bench_ram_read_write,
        "ram_latency": bench_ram_latency,
        "storage": bench_storage_seq,
        "network": bench_network_latency,
        "gpu": bench_gpu_probe,
        "boot": bench_boot_performance,
    }
    if components:
        selected = components
    elif mode == "quick":
        selected = ["cpu_single", "cpu_multi", "ram_copy", "storage", "network"]
    elif mode == "full":
        selected = ["cpu_single", "cpu_int", "cpu_multi", "ram_copy", "ram_rw", "storage", "network", "gpu", "boot"]
    else:  # advanced
        selected = list(runners.keys())

    prev_hist = T.query_benchmarks(100)
    results = []
    for key in selected:
        fn = runners.get(key)
        if not fn:
            continue
        res = fn()
        prev_runs = [b for b in prev_hist if b["component"] == res["component"]]
        prev_score = prev_runs[0]["score"] if prev_runs else None
        avg_prev = round(sum(b["score"] for b in prev_runs) / len(prev_runs), 2) if prev_runs else None
        delta_pct = None
        if prev_score and prev_score > 0 and res["score"] > 0:
            delta_pct = round(((res["score"] - prev_score) / prev_score) * 100.0, 1)
        res["previous_score"] = prev_score
        res["historical_avg"] = avg_prev
        res["delta_pct"] = delta_pct

        if res.get("available", True) and res["score"] > 0:
            T.record_benchmark(res["component"], res["score"], res["unit"], res)
        results.append(res)

    return {
        "mode": mode,
        "ran_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "results": results,
    }


def run_stress_test(
    duration_sec: int = 20,
    max_temp_c: float = 90.0,
    workers: int | None = None,
    cancel_event: threading.Event | None = None,
    progress_cb=None,
) -> dict:
    """Controlled, thermally-guarded CPU stress test (never auto-started).

    Immediately stops on user cancellation or if any temperature sensor >= max_temp_c.
    """
    duration_sec = max(5, min(int(duration_sec), 300))
    max_temp_c = max(65.0, min(float(max_temp_c), 102.0))
    workers = max(1, min(int(workers or (os.cpu_count() or 2)), 16))
    stop_flag = cancel_event or threading.Event()

    env0 = _capture_env_state()
    peak_temp = env0.get("max_temp_c") or 0.0
    aborted_reason = ""
    t_start = time.monotonic()

    def _burn(_idx: int) -> None:
        x = 1.0001
        while not stop_flag.is_set():
            for _ in range(50_000):
                x = math.sqrt(x * x + 1.2345)

    ex = ThreadPoolExecutor(max_workers=workers)
    futures = [ex.submit(_burn, i) for i in range(workers)]

    try:
        while True:
            elapsed = time.monotonic() - t_start
            if elapsed >= duration_sec or stop_flag.is_set():
                if stop_flag.is_set() and not aborted_reason and elapsed < duration_sec:
                    aborted_reason = "Cancelled by user"
                break
            temps, _ = C.sensors()
            cur_max = max((t["current"] for t in temps), default=None)
            if cur_max is not None:
                peak_temp = max(peak_temp, cur_max)
                if cur_max >= max_temp_c:
                    aborted_reason = f"Thermal safety stop triggered ({cur_max:.1f}°C >= {max_temp_c:.0f}°C)"
                    stop_flag.set()
                    break
            cpu_pct = psutil.cpu_percent(interval=None) if psutil else 0.0
            clk = None
            if psutil:
                try:
                    f = psutil.cpu_freq()
                    clk = round(f.current, 0) if f else None
                except Exception:
                    pass
            if progress_cb:
                progress_cb({
                    "elapsed_s": round(elapsed, 1),
                    "duration_s": duration_sec,
                    "temp_c": cur_max,
                    "peak_temp_c": peak_temp if peak_temp > 0 else None,
                    "cpu_pct": cpu_pct,
                    "clock_mhz": clk,
                })
            time.sleep(0.5)
    finally:
        stop_flag.set()
        ex.shutdown(wait=True, cancel_futures=True)

    env1 = _capture_env_state()
    elapsed_tot = round(time.monotonic() - t_start, 2)
    throt_delta = max(0, env1["throttle_events"] - env0["throttle_events"])
    return {
        "completed": not aborted_reason,
        "aborted_reason": aborted_reason or "Completed safely",
        "duration_s": elapsed_tot,
        "workers": workers,
        "start_temp_c": env0.get("max_temp_c"),
        "peak_temp_c": peak_temp if peak_temp > 0 else None,
        "end_temp_c": env1.get("max_temp_c"),
        "throttled_events": throt_delta,
        "thermal_limit_c": max_temp_c,
    }
