# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Stress lab engine: loads the CPU/RAM/GPU while watching temperatures, with a hard safety abort.

Safety design
  * refuses to start if there is no CPU temperature sensor (no safety net)
  * aborts and kills all load the moment the CPU (or GPU) passes the chosen limit
  * aborts if the battery is discharging below 15 %
  * every worker has its own deadline, so it stops by itself even if this program crashes
  * workers run at a lower priority (nice 5) so the desktop stays usable
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import sensor_engine as SE
import tracker as T

BURN_CPU = (
    "import time,sys\n"
    "d=float(sys.argv[1]);x=1.0001\n"
    "while time.time()<d:\n"
    "    for _ in range(300000):\n"
    "        x=(x*1.0000001+0.5)%97.0\n")

BURN_RAM = (
    "import sys,time,signal\n"
    "signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))\n"
    "d=float(sys.argv[1]);mb=int(sys.argv[2]);errs=0;passes=0\n"
    "ch=8*1024*1024;n=max(1,mb*1024*1024//ch)\n"
    "try:\n"
    "    bufs=[bytearray(ch) for _ in range(n)]\n"
    "    while time.time()<d:\n"
    "        for p in (0x55,0xAA,0xFF,0x00,0x0F,0xF0):\n"
    "            full=True\n"
    "            for b in bufs:\n"
    "                b[:]=bytes([p])*ch\n"
    "                if time.time()>=d: full=False;break\n"
    "            if not full: break\n"
    "            for b in bufs:\n"
    "                if b.count(p)!=ch: errs+=1\n"
    "            passes+=1\n"
    "finally:\n"
    "    print('PASSES',passes,'ERRORS',errs,flush=True)\n")

KEYS = ("cpu_temp", "gpu_temp", "ram_temp", "cpu_freq", "cpu_load", "fan_cpu", "fan_gpu", "gpu_load",
        "gpu_power", "throttle", "batt_pct", "batt_discharging", "max_temp")


# ----------------------------------------------------------------------------- scoring
def _clamp(v, lo=0.0, hi=100.0):
    return max(lo, min(hi, v))


def cooling_score(max_t, retention, throttle_events):
    """0-100. Temperature counts 60 %, clock retention 30 %, throttling 10 %."""
    parts = [(0.6, _clamp((100.0 - max_t) / 25.0 * 100.0))]          # 75 C -> 100, 100 C -> 0
    if retention is not None:
        parts.append((0.3, _clamp(retention)))
    if throttle_events is not None:
        parts.append((0.1, _clamp(100.0 - throttle_events * 10)))
    tw = sum(w for w, _ in parts)
    return sum(w * v for w, v in parts) / tw


def _grade(s):
    return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 65 else "D" if s >= 50 else "F"


def summarize(samples, kind, seconds_asked, tool, mem_errors=None, aborted=None):
    temps = [s["cpu_temp"] for s in samples if "cpu_temp" in s]
    res = {"kind": kind, "tool": tool, "seconds_run": round(samples[-1]["ts"] - samples[0]["ts"]) if len(samples) > 1 else 0,
           "aborted": aborted, "mem_errors": mem_errors}
    if not temps:
        res.update(max_temp=None, cooling_score=None, grade="–", verdict="No temperature data was recorded.")
        return res
    freqs = [s["cpu_freq"] for s in samples if s.get("cpu_freq")]
    retention = None
    if len(freqs) >= 8:
        early = sum(freqs[1:4]) / 3
        late = sum(freqs[-max(3, len(freqs) // 4):]) / max(3, len(freqs) // 4)
        retention = _clamp(late / early * 100.0) if early else None
    thr = [s["throttle"] for s in samples if "throttle" in s]
    events = max(thr[-1] - thr[0], 0) if len(thr) >= 2 else None
    max_t = max(temps)
    score = cooling_score(max_t, retention, events)
    if aborted:
        score = min(score, 20.0)
    t80 = next((s["ts"] - samples[0]["ts"] for s in samples if s.get("cpu_temp", 0) >= 80), None)
    gt = [s["gpu_temp"] for s in samples if "gpu_temp" in s]
    fans = [s["fan_cpu"] for s in samples if "fan_cpu" in s]
    if aborted:
        verdict = "Hit the safety limit: the cooling system cannot hold this load. Clean the fans and renew the thermal paste."
    elif score >= 85:
        verdict = "Excellent cooling: temperatures stayed low and the CPU kept its speed."
    elif score >= 70:
        verdict = "Good cooling: some heat build-up but no real problem."
    elif score >= 50:
        verdict = "Marginal cooling: clean the fans and vents; consider renewing the thermal paste."
    else:
        verdict = "Poor cooling: the cooling system needs service (clean fans, renew thermal paste, check the fan)."
    step = max(1, len(samples) // 120)
    base = samples[0]["ts"]
    res.update(max_temp=max_t, avg_temp=sum(temps) / len(temps), start_temp=temps[0],
               gpu_max_temp=max(gt) if gt else None, retention=retention, throttle_events=events,
               fan_max=max(fans) if fans else None, t_to_80=t80, cooling_score=round(score, 1),
               grade=_grade(score), verdict=verdict,
               series=[[round(s["ts"] - base), s.get("cpu_temp"), s.get("gpu_temp"), s.get("cpu_freq")] for s in samples[::step]])
    return res


# ----------------------------------------------------------------------------- the run
class StressRun:
    def __init__(self, kind="cpu", seconds=60, abort_temp=95, engine=None):
        self.engine = engine or SE.shared()
        self.kind, self.seconds, self.abort_temp = kind, int(seconds), float(abort_temp)
        self.samples, self.state, self.reason, self.result = [], "idle", "", None
        self.tool, self.t0 = "", 0.0
        self.ram_mb = None            # override for tests; normally sized from free memory
        self._stop = threading.Event()
        self._procs = []
        self._ram_proc = None
        self._thread = None

    # -- control
    def start(self):
        m = self._metrics()
        if "cpu_temp" not in m:
            self.state = "error"
            self.reason = ("No CPU temperature sensor was found, so a stress test cannot run safely. "
                           "Install lm-sensors and run: sudo sensors-detect --auto")
            return False
        if m.get("batt_discharging") == 1.0 and (m.get("batt_pct") if m.get("batt_pct") is not None else 100) < 25:
            self.state = "error"
            self.reason = "Battery is low and not charging - plug in the charger first."
            return False
        self.state = "running"
        self.t0 = time.time()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()

    def join(self, timeout=None):
        if self._thread:
            self._thread.join(timeout)

    # -- internals
    def _spawn(self):
        deadline = time.time() + self.seconds
        nice = ["nice", "-n", "5"] if shutil.which("nice") else []
        want_cpu = self.kind in ("cpu", "full")
        want_ram = self.kind in ("ram", "full")
        if shutil.which("stress-ng") and (want_cpu or want_ram):
            self.tool = "stress-ng"
            cmd = nice + ["stress-ng", "-t", f"{self.seconds}s"]
            if want_cpu:
                cmd += ["--cpu", "0", "--cpu-method", "matrixprod"]
            if want_ram:
                cmd += ["--vm", "2" if self.kind == "ram" else "1", "--vm-bytes", "60%" if self.kind == "ram" else "35%",
                        "--vm-method", "all", "--verify"]
            self._procs.append(subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        else:
            self.tool = "built-in Python load (lighter than stress-ng)"
            if want_cpu:
                for _ in range(os.cpu_count() or 1):
                    self._procs.append(subprocess.Popen(nice + [sys.executable, "-c", BURN_CPU, str(deadline)]))
            if want_ram:
                import psutil
                mb = self.ram_mb or int(min(psutil.virtual_memory().available * (0.5 if self.kind == "ram" else 0.3) / 1048576, 2048))
                self._ram_proc = subprocess.Popen(nice + [sys.executable, "-c", BURN_RAM, str(deadline), str(max(mb, 64))],
                                                  stdout=subprocess.PIPE, text=True)
                self._procs.append(self._ram_proc)
        if self.kind == "full" and shutil.which("glmark2"):
            env = dict(os.environ, DRI_PRIME="1")
            self._procs.append(subprocess.Popen(["glmark2", "--run-forever", "-s", "640x480"], env=env,
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            self.tool += " + glmark2 (GPU)"

    def _kill(self):
        for p in self._procs:
            if p.poll() is None:
                p.terminate()
        deadline = time.time() + 3
        for p in self._procs:
            try:
                p.wait(max(0.1, deadline - time.time()))
            except Exception:
                p.kill()

    def _metrics(self):
        """Fresh reading from the sensor engine, mapped to the names the stress code uses."""
        eng = self.engine
        if not (eng._thread and eng._thread.is_alive()):
            eng.poll_once()
        r = eng.metrics()
        m = {}
        for src, dst in (("cpu_temp", "cpu_temp"), ("gpu_temp", "gpu_temp"), ("ram_temp", "ram_temp"),
                         ("cpu_mhz", "cpu_freq"), ("cpu_pct", "cpu_load"), ("fan_cpu", "fan_cpu"), ("fan_gpu", "fan_gpu"),
                         ("gpu_pct", "gpu_load"), ("throttle", "throttle"), ("battery_pct", "batt_pct"),
                         ("batt_discharging", "batt_discharging")):
            if src in r:
                m[dst] = r[src]
        if "fan_cpu" not in m and "fan_any" in r:
            m["fan_cpu"] = r["fan_any"]
        return m

    def _sample(self):
        m = self._metrics()
        s = {"ts": time.time()}
        s.update({k: m[k] for k in KEYS if k in m})
        return s

    def _mem_errors(self):
        errs = None
        for p in self._procs:
            if p.stdout is None:
                continue
            try:
                out = p.stdout.read() or ""
            except Exception:
                continue
            if "ERRORS" in out and "PASSES 0 " not in out:
                try:
                    errs = (errs or 0) + int(out.split("ERRORS")[1].split()[0])
                except Exception:
                    pass
            elif "stress-ng" in " ".join(map(str, p.args)):
                low = out.lower()
                if "--verify" in " ".join(map(str, p.args)):
                    errs = (errs or 0) + low.count("miscompare") + low.count("failed")
        return errs

    def _run(self):
        aborted = None
        try:
            self._spawn()
            end = self.t0 + self.seconds
            while not self._stop.is_set():
                s = self._sample()
                self.samples.append(s)
                ct, gt = s.get("cpu_temp"), s.get("gpu_temp")
                if ct is not None and ct >= self.abort_temp:
                    aborted = f"CPU reached {ct:.0f} °C (limit {self.abort_temp:.0f} °C)"
                elif gt is not None and gt >= self.abort_temp + 3:
                    aborted = f"GPU reached {gt:.0f} °C"
                elif s.get("batt_discharging") == 1.0 and s.get("batt_pct", 100) < 15:
                    aborted = "battery dropped below 15%"
                if aborted:
                    break
                if time.time() >= end or all(p.poll() is not None for p in self._procs):
                    break
                self._stop.wait(1.0)
            stopped_by_user = self._stop.is_set() and not aborted
        except Exception as e:          # never leave load running
            aborted = f"internal error: {e}"
            stopped_by_user = False
        finally:
            self._kill()
        errs = self._mem_errors() if self.kind in ("ram", "full") else None
        if len(self.samples) >= 1:
            self.result = summarize(self.samples, self.kind, self.seconds, self.tool, errs, aborted)
            self.result["stopped_early"] = bool(stopped_by_user)
            T.save_stress(self.kind, self.seconds, {k: v for k, v in self.result.items()})
        else:
            self.result = {"kind": self.kind, "aborted": aborted or "stopped immediately", "cooling_score": None,
                           "grade": "–", "verdict": "Too short to measure.", "max_temp": None}
        self.reason = aborted or ""
        self.state = "aborted" if aborted else "done"


# ----------------------------------------------------------------------------- disk speed test
def disk_test(mb=256, path=None):
    """Sequential write/read and random 4K reads on the home drive. Approximate: Linux caching
    cannot be fully bypassed without root, but the file is flushed and evicted between phases."""
    import random
    d = Path(path or (Path.home() / ".cache" / "sysinsight"))
    d.mkdir(parents=True, exist_ok=True)
    f = d / "disktest.bin"
    chunk = os.urandom(4 * 1024 * 1024)
    n = max(1, mb // 4)
    mb = n * 4
    res = {"size_mb": mb}
    try:
        t = time.time()
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        for _ in range(n):
            os.write(fd, chunk)
        os.fsync(fd)
        os.close(fd)
        res["write_mbs"] = mb / max(time.time() - t, 1e-6)
        fd = os.open(f, os.O_RDONLY)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        t = time.time()
        while os.read(fd, 4 * 1024 * 1024):
            pass
        res["read_mbs"] = mb / max(time.time() - t, 1e-6)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        size = os.fstat(fd).st_size
        ops = 1500
        t = time.time()
        for _ in range(ops):
            os.pread(fd, 4096, random.randrange(0, size - 4096) // 4096 * 4096)
        res["rand_iops"] = ops / max(time.time() - t, 1e-6)
        os.close(fd)
    finally:
        try:
            f.unlink()
        except Exception:
            pass
    r, iops = res.get("read_mbs", 0), res.get("rand_iops", 0)
    res["class"] = ("NVMe-class" if r > 1200 else "SATA SSD-class" if r > 300 and iops > 3000
                    else "slow SSD or fast HDD" if r > 120 else "hard-disk-class")
    return res
