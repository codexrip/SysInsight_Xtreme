#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Extreme sensor engine — HWiNFO-style live monitoring for Linux.

* Plugin based: hwmon, per-core CPU, RAPL power, AMD/Intel GPU, battery, memory, disk, network.
* Polls on a background thread (default 1 s) and keeps current / min / max / average per sensor.
* Short in-memory history per sensor for graphs, optional CSV logging, derived "role" metrics
  (cpu_temp, gpu_temp, fan_cpu, ...) used by the stress lab and insights engine.
* Reads only sysfs / psutil, never writes hardware registers, never needs root. Values that need
  root (e.g. RAPL energy on recent kernels) are reported in `engine.issues` instead of failing.
* `sysroot` is injectable so everything is unit-testable against fake /sys trees.
"""
from __future__ import annotations

import csv
import glob
import os
import threading
import time
from collections import deque

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

DEFAULT_SYSROOT = os.environ.get("SYSINSIGHT_SYSROOT", "/sys")

CHIP_NAMES = {
    "coretemp": "CPU (coretemp)", "k10temp": "CPU (k10temp)", "zenpower": "CPU (zenpower)",
    "dell_smm": "Dell SMM (fans & board)", "amdgpu": "GPU (amdgpu)", "radeon": "GPU (radeon)",
    "nouveau": "GPU (nouveau)", "nvme": "NVMe drive", "acpitz": "ACPI thermal zone",
    "iwlwifi_1": "Wi-Fi (iwlwifi)", "pch_haswell": "Chipset (PCH)", "pch_skylake": "Chipset (PCH)",
    "thinkpad": "ThinkPad EC", "asus": "ASUS EC", "drivetemp": "SATA drive", "BAT0": "Battery",
    "ucsi_source_psy_USBC000:001": "USB-C", "ADP1": "AC adapter",
}


def _read(path: str) -> str | None:
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read().strip()
    except (OSError, ValueError):
        return None


def _num(path: str) -> float | None:
    s = _read(path)
    if s is None:
        return None
    try:
        return float(s.split()[0])
    except (ValueError, IndexError):
        return None


def _denied(path: str) -> bool:
    try:
        open(path).close()
        return False
    except PermissionError:
        return True
    except OSError:
        return False


# A reading is (key, group, label, unit, value, role)
Reading = tuple


class Plugin:
    name = "plugin"

    def __init__(self, sysroot: str, engine: "SensorEngine"):
        self.sys = sysroot
        self.engine = engine
        self._prev: dict = {}

    def p(self, *parts: str) -> str:
        return os.path.join(self.sys, *parts)

    def read(self, now: float) -> list[Reading]:
        return []


# --------------------------------------------------------------------------- hwmon
class HwmonPlugin(Plugin):
    name = "hwmon"
    KINDS = (
        ("temp", "_input", 1000.0, "°C"), ("fan", "_input", 1.0, "RPM"), ("in", "_input", 1000.0, "V"),
        ("power", "_average", 1e6, "W"), ("power", "_input", 1e6, "W"), ("curr", "_input", 1000.0, "A"),
        ("freq", "_input", 1e6, "MHz"),
    )

    def read(self, now):
        out: list[Reading] = []
        seen: dict[str, int] = {}
        for d in sorted(glob.glob(self.p("class", "hwmon", "hwmon*")), key=_natkey):
            chip = _read(os.path.join(d, "name")) or os.path.basename(d)
            n = seen.get(chip, 0)
            seen[chip] = n + 1
            suffix = f" #{n + 1}" if n else ""
            group = CHIP_NAMES.get(chip, chip) + suffix
            for kind, tail, div, unit in self.KINDS:
                for f in sorted(glob.glob(os.path.join(d, f"{kind}[0-9]*{tail}")), key=_natkey):
                    base = os.path.basename(f)[: -len(tail)]
                    if kind == "power" and tail == "_input" and os.path.exists(os.path.join(d, base + "_average")):
                        continue
                    v = _num(f)
                    if v is None:
                        continue
                    if kind == "temp" and (v <= -100000 or v >= 250000):
                        continue
                    label = _read(os.path.join(d, base + "_label")) or base
                    val = v / div
                    if kind == "fan" and val < 0:
                        continue
                    key = f"hwmon:{chip}{suffix}:{base}"
                    out.append((key, group, label, unit, val, _role(chip, kind, label)))
        return out


def _natkey(s: str):
    import re
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", s)]


def _role(chip: str, kind: str, label: str):
    l = label.lower()
    if kind == "temp":
        if chip == "coretemp" and l.startswith("package"):
            return ("cpu_temp", 0)
        if chip in ("k10temp", "zenpower") and l in ("tctl", "tdie"):
            return ("cpu_temp", 0)
        if chip == "coretemp" and l.startswith("core"):
            return ("cpu_temp", 2)
        if chip in ("amdgpu", "radeon", "nouveau") and l in ("edge", "temp1", "junction"):
            return ("gpu_temp", 0 if l == "edge" else 1)
        if chip == "dell_smm" and "cpu" in l:
            return ("cpu_temp", 3)
        if chip == "dell_smm" and "gpu" in l:
            return ("gpu_temp", 2)
        if chip == "dell_smm" and ("dimm" in l or "ram" in l):
            return ("ram_temp", 0)
        if chip == "nvme" and l == "composite":
            return ("ssd_temp", 0)
        if chip == "acpitz":
            return ("board_temp", 0)
    if kind == "fan":
        if any(k in l for k in ("processor", "cpu")):
            return ("fan_cpu", 0)
        if any(k in l for k in ("video", "gpu")):
            return ("fan_gpu", 0)
        return ("fan_any", 1)
    return None


# --------------------------------------------------------------------------- CPU
class CpuPlugin(Plugin):
    name = "cpu"

    def read(self, now):
        out: list[Reading] = []
        if psutil:
            per = psutil.cpu_percent(percpu=True)       # non-blocking: since last call
            if per:
                out.append(("cpu:total", "CPU load", "Total CPU usage", "%", sum(per) / len(per), "cpu_pct"))
                for i, v in enumerate(per):
                    out.append((f"cpu:load:{i}", "CPU load", f"Core {i} usage", "%", v, None))
            try:
                ct = psutil.cpu_times_percent(interval=None)
                out.append(("cpu:iowait", "CPU load", "I/O wait", "%", getattr(ct, "iowait", 0.0), None))
                out.append(("cpu:system", "CPU load", "Kernel (system) time", "%", ct.system, None))
            except Exception:
                pass
        try:
            l1 = os.getloadavg()[0]
            out.append(("cpu:load1", "CPU load", "Load average (1 min)", "", l1, None))
        except OSError:
            pass
        freqs = []
        for f in sorted(glob.glob(self.p("devices", "system", "cpu", "cpu[0-9]*", "cpufreq", "scaling_cur_freq")), key=_natkey):
            v = _num(f)
            if v is None:
                continue
            idx = f.split("/cpu")[-1].split("/")[0]
            freqs.append(v / 1000.0)
            out.append((f"cpu:freq:{idx}", "CPU clocks", f"Core {idx} clock", "MHz", v / 1000.0, None))
        if freqs:
            out.append(("cpu:freq:avg", "CPU clocks", "Average clock", "MHz", sum(freqs) / len(freqs), "cpu_mhz"))
            out.append(("cpu:freq:max", "CPU clocks", "Highest core clock", "MHz", max(freqs), None))
        thr = 0
        found = False
        for f in glob.glob(self.p("devices", "system", "cpu", "cpu[0-9]*", "thermal_throttle", "*_throttle_count")):
            v = _num(f)
            if v is not None:
                found = True
                thr += int(v)
        if found:
            out.append(("cpu:throttle", "CPU clocks", "Thermal throttle events (total)", "", float(thr), "throttle"))
        return out


# --------------------------------------------------------------------------- RAPL power
class RaplPlugin(Plugin):
    name = "rapl"

    def read(self, now):
        out: list[Reading] = []
        denied = False
        for d in sorted(glob.glob(self.p("class", "powercap", "intel-rapl:*")), key=_natkey):
            name = _read(os.path.join(d, "name")) or os.path.basename(d)
            ef = os.path.join(d, "energy_uj")
            if _denied(ef):
                denied = True
                continue
            e = _num(ef)
            if e is None:
                continue
            key = f"rapl:{os.path.basename(d)}"
            prev = self._prev.get(key)
            self._prev[key] = (now, e)
            if not prev or now <= prev[0]:
                continue
            de = e - prev[1]
            if de < 0:
                rng = _num(os.path.join(d, "max_energy_range_uj")) or 0.0
                de += rng
            w = de / 1e6 / (now - prev[0])
            if 0 <= w < 1000:
                label = {"package-0": "CPU package power", "core": "CPU cores power", "uncore": "iGPU / uncore power",
                         "dram": "DRAM power"}.get(name, f"{name} power")
                out.append((key, "CPU power (RAPL)", label, "W", w, "cpu_power" if name == "package-0" else None))
        if denied:
            self.engine.issues["rapl"] = "CPU power (RAPL) needs root on this kernel — use Unlock Root Telemetry"
        else:
            self.engine.issues.pop("rapl", None)
        return out


# --------------------------------------------------------------------------- GPU
class GpuPlugin(Plugin):
    name = "gpu"

    def read(self, now):
        out: list[Reading] = []
        for card in sorted(glob.glob(self.p("class", "drm", "card[0-9]")), key=_natkey):
            dev = os.path.join(card, "device")
            cname = os.path.basename(card)
            drv = os.path.basename(os.path.realpath(os.path.join(dev, "driver"))) if os.path.exists(os.path.join(dev, "driver")) else ""
            if drv == "amdgpu":
                group = f"GPU {cname} (amdgpu)"
                rs = _read(os.path.join(dev, "power", "runtime_status"))
                awake = 0.0 if rs == "suspended" else 1.0
                out.append((f"gpu:{cname}:awake", group, "Powered on (0 = sleeping)", "", awake, None))
                if not awake:
                    continue        # never wake a sleeping dGPU just to read a counter
                b = _num(os.path.join(dev, "gpu_busy_percent"))
                if b is not None:
                    out.append((f"gpu:{cname}:busy", group, "GPU load", "%", b, "gpu_pct"))
                mb = _num(os.path.join(dev, "mem_busy_percent"))
                if mb is not None:
                    out.append((f"gpu:{cname}:membusy", group, "Memory controller load", "%", mb, None))
                vu, vt = _num(os.path.join(dev, "mem_info_vram_used")), _num(os.path.join(dev, "mem_info_vram_total"))
                if vu is not None and vt:
                    out.append((f"gpu:{cname}:vram", group, "VRAM used", "MB", vu / 1048576, None))
                    out.append((f"gpu:{cname}:vrampct", group, "VRAM used (%)", "%", vu / vt * 100, None))
                for nm, label in (("pp_dpm_sclk", "GPU core clock"), ("pp_dpm_mclk", "GPU memory clock")):
                    txt = _read(os.path.join(dev, nm))
                    if txt:
                        for line in txt.splitlines():
                            if line.rstrip().endswith("*"):
                                try:
                                    out.append((f"gpu:{cname}:{nm}", group, label, "MHz",
                                                float(line.split(":")[1].strip().lower().replace("mhz", "").replace("*", "").strip()), None))
                                except (ValueError, IndexError):
                                    pass
            elif drv == "i915" or drv == "xe":
                group = f"GPU {cname} ({drv})"
                f = _num(os.path.join(card, "gt_cur_freq_mhz"))
                if f is not None:
                    out.append((f"gpu:{cname}:clk", group, "iGPU clock", "MHz", f, None))
                rc6 = _num(os.path.join(card, "power", "rc6_residency_ms"))
                if rc6 is not None:
                    prev = self._prev.get(cname)
                    self._prev[cname] = (now, rc6)
                    if prev and now > prev[0]:
                        idle = (rc6 - prev[1]) / ((now - prev[0]) * 1000.0) * 100.0
                        out.append((f"gpu:{cname}:busy", group, "iGPU load (100 − RC6 idle)", "%", max(0.0, min(100.0, 100.0 - idle)), None))
        return out


# --------------------------------------------------------------------------- battery / AC
class BatteryPlugin(Plugin):
    name = "battery"

    def read(self, now):
        out: list[Reading] = []
        for b in sorted(glob.glob(self.p("class", "power_supply", "BAT*")), key=_natkey):
            n = os.path.basename(b)
            g = f"Battery {n}"
            cap = _num(os.path.join(b, "capacity"))
            if cap is not None:
                out.append((f"bat:{n}:pct", g, "Charge", "%", cap, "battery_pct"))
            v = _num(os.path.join(b, "voltage_now"))
            i = _num(os.path.join(b, "current_now"))
            pw = _num(os.path.join(b, "power_now"))
            if v is not None:
                out.append((f"bat:{n}:v", g, "Voltage", "V", v / 1e6, None))
            if i is not None:
                out.append((f"bat:{n}:a", g, "Current", "A", i / 1e6, None))
            if pw is None and v is not None and i is not None:
                pw = v * i / 1e6
            if pw is not None:
                out.append((f"bat:{n}:w", g, "Power flow", "W", pw / 1e6, "batt_watts"))
            full = _num(os.path.join(b, "energy_full")) or _num(os.path.join(b, "charge_full"))
            des = _num(os.path.join(b, "energy_full_design")) or _num(os.path.join(b, "charge_full_design"))
            if full and des:
                out.append((f"bat:{n}:health", g, "Health (full / design)", "%", full / des * 100.0, "batt_health"))
            st = _read(os.path.join(b, "status"))
            if st:
                out.append((f"bat:{n}:onbatt", g, "Discharging (1 = on battery)", "", 1.0 if st.lower().startswith("discharg") else 0.0, "batt_discharging"))
            cyc = _num(os.path.join(b, "cycle_count"))
            if cyc:                                        # 0 means "not reported" on many Dell packs
                out.append((f"bat:{n}:cycles", g, "Charge cycles", "", cyc, None))
        return out


# --------------------------------------------------------------------------- memory / disk / network
class MemPlugin(Plugin):
    name = "mem"

    def read(self, now):
        if not psutil:
            return []
        vm, sw = psutil.virtual_memory(), psutil.swap_memory()
        return [
            ("mem:pct", "Memory", "RAM used", "%", vm.percent, "mem_pct"),
            ("mem:used", "Memory", "RAM used", "MB", (vm.total - vm.available) / 1048576, None),
            ("mem:avail", "Memory", "RAM available", "MB", vm.available / 1048576, None),
            ("mem:swap", "Memory", "Swap used", "%", sw.percent, "swap_pct"),
        ]


class DiskPlugin(Plugin):
    name = "disk"

    def read(self, now):
        if not psutil:
            return []
        try:
            cur = psutil.disk_io_counters(perdisk=True) or {}
        except Exception:
            return []
        out: list[Reading] = []
        import re
        for dev, c in cur.items():
            if not re.match(r"^(sd[a-z]+|nvme\d+n\d+|vd[a-z]+|mmcblk\d+)$", dev):
                continue
            prev = self._prev.get(dev)
            self._prev[dev] = (now, c)
            if not prev or now <= prev[0]:
                continue
            dt = now - prev[0]
            g = f"Disk {dev}"
            out.append((f"disk:{dev}:r", g, "Read", "MB/s", (c.read_bytes - prev[1].read_bytes) / dt / 1048576, "disk_r"))
            out.append((f"disk:{dev}:w", g, "Write", "MB/s", (c.write_bytes - prev[1].write_bytes) / dt / 1048576, "disk_w"))
            bt = getattr(c, "busy_time", None)
            if bt is not None:
                out.append((f"disk:{dev}:busy", g, "Active time", "%",
                            max(0.0, min(100.0, (bt - prev[1].busy_time) / (dt * 1000.0) * 100.0)), None))
        return out


class NetPlugin(Plugin):
    name = "net"

    def read(self, now):
        if not psutil:
            return []
        try:
            cur = psutil.net_io_counters(pernic=True) or {}
            stats = psutil.net_if_stats()
        except Exception:
            return []
        out: list[Reading] = []
        for nic, c in cur.items():
            if nic == "lo" or not getattr(stats.get(nic), "isup", False):
                continue
            prev = self._prev.get(nic)
            self._prev[nic] = (now, c)
            if not prev or now <= prev[0]:
                continue
            dt = now - prev[0]
            g = f"Network {nic}"
            out.append((f"net:{nic}:down", g, "Download", "KB/s", (c.bytes_recv - prev[1].bytes_recv) / dt / 1024, "net_down"))
            out.append((f"net:{nic}:up", g, "Upload", "KB/s", (c.bytes_sent - prev[1].bytes_sent) / dt / 1024, "net_up"))
            out.append((f"net:{nic}:err", g, "Errors + drops (total)", "", float(c.errin + c.errout + c.dropin + c.dropout), None))
        return out


PLUGINS = (HwmonPlugin, CpuPlugin, RaplPlugin, GpuPlugin, BatteryPlugin, MemPlugin, DiskPlugin, NetPlugin)


# --------------------------------------------------------------------------- engine
class SensorEngine:
    def __init__(self, interval: float = 1.0, sysroot: str | None = None, history: int = 900):
        self.interval = max(0.25, float(interval))
        self.sysroot = sysroot or DEFAULT_SYSROOT
        self.history_len = history
        self.issues: dict[str, str] = {}
        self.plugins = [cls(self.sysroot, self) for cls in PLUGINS]
        self._lock = threading.RLock()
        self._meta: dict[str, dict] = {}
        self._hist: dict[str, deque] = {}
        self._order: list[str] = []
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.paused = False
        self.listeners: list = []
        self._csv = None
        self._csv_writer = None
        self._csv_keys: list[str] = []
        self.started_at = time.time()
        self.polls = 0

    # -- polling
    def poll_once(self, now: float | None = None) -> dict[str, float]:
        now = time.time() if now is None else now
        values: dict[str, float] = {}
        for pl in self.plugins:
            try:
                rows = pl.read(now)
            except Exception as exc:       # one bad plugin must never kill monitoring
                self.issues[f"plugin:{pl.name}"] = f"{pl.name}: {exc}"
                continue
            self.issues.pop(f"plugin:{pl.name}", None)
            with self._lock:
                for key, group, label, unit, val, role in rows:
                    if val is None or val != val:        # NaN guard
                        continue
                    m = self._meta.get(key)
                    if m is None:
                        m = self._meta[key] = {"key": key, "group": group, "label": label, "unit": unit, "role": role,
                                               "min": val, "max": val, "sum": 0.0, "n": 0, "cur": val}
                        self._hist[key] = deque(maxlen=self.history_len)
                        self._order.append(key)
                    m["cur"] = val
                    m["min"] = min(m["min"], val)
                    m["max"] = max(m["max"], val)
                    m["sum"] += val
                    m["n"] += 1
                    m["seen"] = now
                    self._hist[key].append((now, val))
                    values[key] = val
        self.polls += 1
        self._write_csv(now, values)
        for cb in list(self.listeners):
            try:
                cb(self)
            except Exception:
                pass
        return values

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.poll_once()                       # prime rate counters

        def loop():
            nxt = time.time() + self.interval
            while not self._stop.is_set():
                delay = nxt - time.time()
                if delay > 0 and self._stop.wait(delay):
                    break
                nxt = max(nxt + self.interval, time.time() + 0.05)
                if not self.paused:
                    self.poll_once()
        self._thread = threading.Thread(target=loop, name="sysinsight-sensors", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self.csv_stop()

    def set_interval(self, seconds: float):
        self.interval = max(0.25, float(seconds))

    # -- reading results
    def snapshot(self) -> list[dict]:
        with self._lock:
            out = []
            for k in self._order:
                m = self._meta[k]
                out.append({"key": k, "group": m["group"], "label": m["label"], "unit": m["unit"], "role": m["role"],
                            "cur": m["cur"], "min": m["min"], "max": m["max"],
                            "avg": m["sum"] / m["n"] if m["n"] else m["cur"], "n": m["n"],
                            "stale": (m.get("seen") or 0) < (time.time() - max(5.0, self.interval * 4))})
            return out

    def history(self, key: str, seconds: float | None = None) -> list[tuple[float, float]]:
        with self._lock:
            h = list(self._hist.get(key, ()))
        if seconds:
            cut = time.time() - seconds
            h = [p for p in h if p[0] >= cut]
        return h

    def get(self, key: str):
        with self._lock:
            m = self._meta.get(key)
            return m["cur"] if m else None

    def reset_minmax(self):
        with self._lock:
            for m in self._meta.values():
                m["min"] = m["max"] = m["cur"]
                m["sum"], m["n"] = m["cur"], 1

    def metrics(self) -> dict:
        """Best value per role: cpu_temp, gpu_temp, fan_cpu, ssd_temp, cpu_pct, throttle ..."""
        best: dict[str, tuple[int, float]] = {}
        with self._lock:
            for m in self._meta.values():
                r = m["role"]
                if not r:
                    continue
                name, prio = (r if isinstance(r, tuple) else (r, 0))
                if time.time() - (m.get("seen") or 0) > max(10.0, self.interval * 6):
                    continue
                cur = best.get(name)
                if cur is None or prio < cur[0] or (prio == cur[0] and name.endswith("_temp") and m["cur"] > cur[1]):
                    best[name] = (prio, m["cur"])
        out = {k: v[1] for k, v in best.items()}
        # a fan reported as 0 RPM is information, but "fan_any" must be a real spinning fan
        return out

    # -- CSV logging (HWiNFO style: one row per poll, one column per sensor)
    def csv_start(self, path: str, keys: list[str] | None = None) -> str:
        self.csv_stop()
        with self._lock:
            self._csv_keys = list(keys) if keys else list(self._order)
            hdr = ["Date", "Time"] + [f"{self._meta[k]['group']} - {self._meta[k]['label']} [{self._meta[k]['unit']}]"
                                      for k in self._csv_keys if k in self._meta]
            self._csv_keys = [k for k in self._csv_keys if k in self._meta]
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
            self._csv = open(path, "w", newline="", encoding="utf-8")
            self._csv_writer = csv.writer(self._csv)
            self._csv_writer.writerow(hdr)
        return path

    def csv_stop(self):
        with self._lock:
            if self._csv:
                try:
                    self._csv.close()
                finally:
                    self._csv = self._csv_writer = None

    @property
    def csv_active(self) -> bool:
        return self._csv is not None

    def _write_csv(self, now: float, values: dict):
        with self._lock:
            if not self._csv_writer:
                return
            lt = time.localtime(now)
            row = [time.strftime("%Y-%m-%d", lt), time.strftime("%H:%M:%S", lt) + f".{int((now % 1) * 1000):03d}"]
            row += [("" if values.get(k) is None else f"{values[k]:.3f}") for k in self._csv_keys]
            self._csv_writer.writerow(row)
            self._csv.flush()


_ENGINE: SensorEngine | None = None


def shared() -> SensorEngine:
    """Process-wide engine used by the GUI pages, stress lab and insights."""
    global _ENGINE
    if _ENGINE is None:
        _ENGINE = SensorEngine()
    return _ENGINE


if __name__ == "__main__":      # quick CLI: python3 sensor_engine.py [seconds]
    import sys
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 3
    e = SensorEngine(0.5)
    e.poll_once()
    t_end = time.time() + secs
    while time.time() < t_end:
        time.sleep(0.5)
        e.poll_once()
    for s in e.snapshot():
        print(f"{s['group']:<28} {s['label']:<34} {s['cur']:>10.2f} {s['unit']:<5} min {s['min']:.1f} max {s['max']:.1f} avg {s['avg']:.1f}")
    for k, v in e.issues.items():
        print("NOTE:", v)
