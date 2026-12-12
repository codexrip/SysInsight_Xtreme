# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Extreme Linux system & hardware collectors for SysInsight Extreme v0.2.0.

Pure data layer (no PyQt6 imports). Supports broad Linux hardware with
specialized handling for Dell Precision M6800 (Intel HD 4600, AMD FirePro M6100,
amdgpu/radeon, dell_smm, coretemp) and sleep-safe discrete GPU inspection.
Distinguishes MEASURED, DETECTED, DOCUMENTED, INFERRED, UNAVAILABLE, and UNSUPPORTED data.
"""
from __future__ import annotations

import configparser
import glob
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None

import privileged_helper as PH
import tracker

HOME = tracker.USER_HOME


# ---------------------------------------------------------------------------
# Data Provenance & Helpers
# ---------------------------------------------------------------------------
def meta_value(
    value,
    unit: str = "",
    source: str = "sysfs",
    classification: str = "MEASURED",
    confidence: str = "High",
    error: str | None = None,
) -> dict:
    """Create standardized structured telemetry metadata (Section 28)."""
    avail = classification not in ("UNAVAILABLE", "UNSUPPORTED", "NOT TESTED") and value is not None
    return {
        "value": value,
        "unit": unit,
        "source": source,
        "timestamp": time.time(),
        "classification": classification,
        "available": avail,
        "confidence": confidence if avail else "None",
        "error": error,
    }


VIRTUAL_DISK_PREFIXES = ("zram", "loop", "ram", "nbd", "dm-")
# Parsed command output must not depend on the user's language (a localized journalctl/ip/lsblk breaks text parsing)
C_LOCALE_ENV = {"LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"}


def run(cmd: list[str], timeout: int = 10, include_err: bool = False) -> str:
    try:
        r = subprocess.run(
            cmd,
            env={**os.environ, **C_LOCALE_ENV},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (r.stdout or "").strip()
        if not out and include_err:
            out = (r.stderr or "").strip()
        return out
    except Exception:
        return ""


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def read(path: str | Path, default: str = "") -> str:
    try:
        return Path(path).read_text(errors="ignore").strip()
    except Exception:
        return default


def num(path: str | Path, default: float | None = None) -> float | None:
    try:
        return float(read(path))
    except Exception:
        return default


def fmt_bytes(n: float | int | None, suffix: str = "B") -> str:
    val = float(n or 0)
    for u in ("", "K", "M", "G", "T", "P"):
        if abs(val) < 1024:
            return f"{val:.0f} {suffix}" if u == "" else f"{val:.1f} {u}{suffix}"
        val /= 1024
    return f"{val:.1f} E{suffix}"


def fmt_bitrate(bytes_per_sec: float | int | None) -> str:
    """Dynamically scale network throughput in bps, Kbps, Mbps, or Gbps."""
    bits = max(0.0, float(bytes_per_sec or 0)) * 8.0
    if bits < 1000:
        return f"{bits:.0f} bps"
    if bits < 1_000_000:
        kbps = bits / 1000.0
        return f"{kbps:.0f} Kbps" if kbps >= 100 else f"{kbps:.1f} Kbps"
    if bits < 1_000_000_000:
        mbps = bits / 1_000_000.0
        return f"{mbps:.0f} Mbps" if mbps >= 100 else f"{mbps:.1f} Mbps"
    return f"{bits / 1_000_000_000:.2f} Gbps"


def fmt_rate(bps: float | int | None) -> str:
    return fmt_bytes(bps) + "/s"


def fmt_duration(sec: float | int | None) -> str:
    s = int(max(0, sec or 0))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def mount_fstype_for_path(target: str | Path) -> str:
    """Determine actual filesystem type for a directory (e.g. detect tmpfs on /tmp)."""
    p = os.path.abspath(str(target))
    out = run(["findmnt", "-n", "-o", "FSTYPE", "-T", p], 3)
    if out:
        return out.splitlines()[0].strip()
    out = run(["df", "-T", "-P", p], 3)
    lines = out.splitlines()
    if len(lines) >= 2:
        cols = lines[1].split()
        if len(cols) >= 2:
            return cols[1]
    return "unknown"


# ---------------------------------------------------------------------------
# System, Firmware, Motherboard & CPU Vulnerabilities
# ---------------------------------------------------------------------------
def os_release() -> dict[str, str]:
    d: dict[str, str] = {}
    for line in read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            d[k] = v.strip('"')
    return d


def tpm_status() -> dict:
    if os.path.exists("/sys/class/tpm/tpm0"):
        ver = read("/sys/class/tpm/tpm0/tpm_version_major", "unknown")
        desc = read("/sys/class/tpm/tpm0/device/description", "TPM Security Device")
        return {"present": True, "version": f"TPM {ver}.0" if ver.isdigit() else ver, "description": desc}
    return {"present": False, "version": "Not detected", "description": "No /sys/class/tpm/tpm0 exposed"}


def system_info(allow_prompt: bool = False) -> dict[str, str]:
    dmi = "/sys/class/dmi/id/"
    osr = os_release()
    boot = psutil.boot_time() if psutil else (time.time() - (num("/proc/uptime") or 0))
    sb = run(["mokutil", "--sb-state"], 4, include_err=True)
    serial = read(dmi + "product_serial", "")
    if not serial and (allow_prompt or os.geteuid() == 0):
        priv = PH.run_privileged("dmidecode_system", allow_prompt=allow_prompt or os.geteuid() == 0)
        if priv.get("ok"):
            m = re.search(r"Serial Number:\s*(.+)", priv["stdout"])
            if m:
                serial = m.group(1).strip()
    users = ", ".join(sorted({u.name for u in psutil.users()})) if psutil else (tracker.USER_NAME or os.environ.get("USER", "n/a"))
    tpm = tpm_status()
    return {
        "Hostname": socket.gethostname(),
        "Operating system": osr.get("PRETTY_NAME", platform.system()),
        "Kernel": platform.release(),
        "Kernel build": platform.version(),
        "Architecture": platform.machine(),
        "Desktop": os.environ.get("XDG_CURRENT_DESKTOP", "unknown"),
        "Session type": os.environ.get("SYSINSIGHT_SESSION_TYPE") or os.environ.get("XDG_SESSION_TYPE", "unknown"),
        "Boot mode": "UEFI" if os.path.exists("/sys/firmware/efi") else "Legacy BIOS",
        "Secure Boot": sb.splitlines()[0] if sb else "unknown (mokutil unavailable)",
        "TPM": f"{tpm['version']} ({tpm['description']})" if tpm["present"] else "Not detected",
        "Uptime": fmt_duration(time.time() - boot),
        "Last boot": time.strftime("%Y-%m-%d %H:%M", time.localtime(boot)),
        "Manufacturer": read(dmi + "sys_vendor", "n/a"),
        "Product": read(dmi + "product_name", "n/a"),
        "Product version": read(dmi + "product_version", "n/a"),
        "Board revision": read(dmi + "board_version", "n/a"),
        "Service Tag / Serial": serial or "requires root (unlock privileged diagnostics)",
        "Chassis type": read(dmi + "chassis_type", "n/a"),
        "Motherboard": (read(dmi + "board_vendor") + " " + read(dmi + "board_name")).strip() or "n/a",
        "BIOS vendor": read(dmi + "bios_vendor", "n/a"),
        "BIOS version": read(dmi + "bios_version", "n/a"),
        "BIOS date": read(dmi + "bios_date", "n/a"),
        "Users logged in": users or "n/a",
    }


def motherboard_telemetry() -> dict:
    """Read exposed motherboard voltages, board/VRM temps, thermal zones, and cooling devices."""
    voltages = []
    board_temps = []
    for hm in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        chip = read(hm + "/name", os.path.basename(hm))
        dev_link = hm + "/device"
        if os.path.exists(dev_link + "/power/runtime_status") and _pci_runtime_status(dev_link) == "suspended":
            continue
        for vin in sorted(glob.glob(hm + "/in*_input")):
            idx = re.search(r"in(\d+)_input$", vin).group(1)
            mv = num(vin)
            if mv is None:
                continue
            lbl = read(f"{hm}/in{idx}_label", f"{chip} in{idx}")
            voltages.append({"chip": chip, "label": lbl, "volts": round(mv / 1000.0, 3)})
        for tin in sorted(glob.glob(hm + "/temp*_input")):
            idx = re.search(r"temp(\d+)_input$", tin).group(1)
            lbl = read(f"{hm}/temp{idx}_label", f"{chip} temp{idx}")
            if any(k in (chip + lbl).lower() for k in ("dell_smm", "acpitz", "pch", "vrm", "ambient", "motherboard", "sodimm", "dimm", "systin")):
                val = num(tin)
                if val is not None:
                    board_temps.append({"chip": chip, "label": lbl, "temp_c": round(val / 1000.0 if val > 200 else val, 1)})

    zones = []
    for tz in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
        t = num(tz + "/temp")
        trips = []
        for tp in sorted(glob.glob(tz + "/trip_point_*_temp")):
            idx = re.search(r"trip_point_(\d+)_temp", tp).group(1)
            tv = num(tp)
            ttype = read(f"{tz}/trip_point_{idx}_type", "trip")
            if tv is not None:
                trips.append(f"{ttype}={tv / 1000.0:.0f}°C")
        zones.append({
            "zone": os.path.basename(tz),
            "type": read(tz + "/type", "unknown"),
            "temp_c": round(t / 1000.0, 1) if t is not None else None,
            "trips": ", ".join(trips[:4]) or "none",
        })

    cooling_devs = []
    for cd in sorted(glob.glob("/sys/class/thermal/cooling_device*")):
        cooling_devs.append({
            "device": os.path.basename(cd),
            "type": read(cd + "/type", "unknown"),
            "cur_state": read(cd + "/cur_state", "n/a"),
            "max_state": read(cd + "/max_state", "n/a"),
        })

    return {
        "voltages": voltages,
        "board_temps": board_temps,
        "thermal_zones": zones,
        "cooling_devices": cooling_devs,
        "tpm": tpm_status(),
        "limitation_note": (
            "Software cannot directly measure physical motherboard capacitors, PCB traces, solder joints, or board corrosion. "
            "Voltage/VRM readings appear only when exposed by kernel SuperIO/EC drivers."
        ),
    }


def cpu_vulnerabilities() -> list[dict]:
    """Read Linux kernel speculative/hardware vulnerability mitigation status."""
    rows = []
    for p in sorted(glob.glob("/sys/devices/system/cpu/vulnerabilities/*")):
        name = os.path.basename(p)
        status = read(p, "Unknown")
        low = status.lower()
        vulnerable = low.startswith("vulnerable")
        mitigated = ("mitigation" in low) or ("not affected" in low)
        rows.append({
            "name": name,
            "status": status,
            "vulnerable": vulnerable,
            "mitigated": mitigated,
        })
    return rows


def thermal_throttle_status() -> dict:
    base = "/sys/devices/system/cpu"
    pkg_count = 0
    core_count = 0
    for p in glob.glob(f"{base}/cpu*/thermal_throttle/package_throttle_count"):
        v = num(p)
        if v:
            pkg_count = max(pkg_count, int(v))
    for p in glob.glob(f"{base}/cpu*/thermal_throttle/core_throttle_count"):
        v = num(p)
        if v:
            core_count += int(v)
    power_limit_count = 0
    for p in glob.glob(f"{base}/cpu*/thermal_throttle/package_power_limit_count"):
        v = num(p)
        if v:
            power_limit_count = max(power_limit_count, int(v))
    return {
        "package_throttle_count": pkg_count,
        "core_throttle_count": core_count,
        "power_limit_count": power_limit_count,
        "any_throttled": (pkg_count > 0 or core_count > 0),
    }


def cpu_power_watts() -> float | None:
    """Read Intel/AMD RAPL energy_uj delta if readable without root."""
    rapl = "/sys/class/powercap/intel-rapl:0/energy_uj"
    if not os.path.exists(rapl):
        return None
    e1 = num(rapl)
    if e1 is None:
        return None
    t1 = time.monotonic()
    time.sleep(0.08)
    e2 = num(rapl)
    t2 = time.monotonic()
    if e2 is None or e2 < e1 or t2 <= t1:
        return None
    return round(((e2 - e1) / 1e6) / (t2 - t1), 2)


def cpu_info() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in run(["lscpu"]).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    keys = [
        "Model name", "Vendor ID", "Architecture", "CPU(s)", "Thread(s) per core",
        "Core(s) per socket", "Socket(s)", "CPU max MHz", "CPU min MHz",
        "L1d cache", "L1i cache", "L2 cache", "L3 cache", "Virtualization", "Flags",
    ]
    res = {k: out[k] for k in keys if k in out}
    if "Flags" in res:
        res["Flags"] = res["Flags"][:180] + "…"
    # Extract microcode version from /proc/cpuinfo
    mc = ""
    for line in read("/proc/cpuinfo").splitlines():
        if line.lower().startswith("microcode"):
            mc = line.split(":", 1)[1].strip()
            break
    if mc:
        res["Microcode"] = mc
    gov = read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "n/a")
    drv = read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver", "n/a")
    res["Scaling driver"] = drv
    res["Scaling governor"] = gov
    throt = thermal_throttle_status()
    res["Thermal throttle events"] = f"Pkg: {throt['package_throttle_count']} / Cores: {throt['core_throttle_count']} (Power-limit: {throt['power_limit_count']})"
    if psutil:
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        res["RAM total"] = fmt_bytes(vm.total)
        res["RAM available"] = fmt_bytes(vm.available)
        res["Swap total"] = fmt_bytes(sw.total)
    return res


def memory_pressure_psi() -> dict | None:
    raw = read("/proc/pressure/memory")
    if not raw:
        return None
    res = {}
    for line in raw.splitlines():
        parts = line.split()
        if not parts:
            continue
        kind = parts[0]
        vals = {}
        for kv in parts[1:]:
            if "=" in kv:
                k, v = kv.split("=", 1)
                try:
                    vals[k] = float(v)
                except ValueError:
                    pass
        res[kind] = vals
    return res


def edac_memory_status() -> dict:
    """Check Linux EDAC ECC memory controller sysfs counters (unprivileged)."""
    mcs = sorted(glob.glob("/sys/devices/system/edac/mc/mc*"))
    if not mcs:
        return {"supported": False, "controllers": [], "ce_total": 0, "ue_total": 0, "note": "No EDAC ECC memory controller exposed (normal for non-ECC RAM)"}
    ctrls = []
    ce_tot = 0
    ue_tot = 0
    for mc in mcs:
        ce = int(num(mc + "/ce_count") or 0)
        ue = int(num(mc + "/ue_count") or 0)
        ce_tot += ce
        ue_tot += ue
        ctrls.append({
            "controller": os.path.basename(mc),
            "name": read(mc + "/mc_name", "unknown"),
            "size_mb": int(num(mc + "/size_mb") or 0),
            "ce_count": ce,
            "ue_count": ue,
        })
    return {"supported": True, "controllers": ctrls, "ce_total": ce_tot, "ue_total": ue_tot, "note": "EDAC ECC hardware telemetry active"}


def ram_modules(allow_prompt: bool = False) -> dict:
    """Parse DIMM slot details via dmidecode when root authorization is granted."""
    edac = edac_memory_status()
    priv = PH.run_privileged("dmidecode_memory", ttl=600.0, allow_prompt=allow_prompt)
    if not priv.get("ok"):
        return {
            "available": False,
            "reason": priv.get("error", "Privileged DMI access required to inspect physical RAM DIMM slots"),
            "slots": [],
            "ecc": "EDAC active" if edac["supported"] else "Unknown (requires root DMI)",
            "edac": edac,
            "channels_hint": "Unknown (requires DMI slot table)",
        }
    slots = []
    ecc_info = "None detected"
    blocks = priv["stdout"].split("Memory Device\n")
    for blk in blocks[1:]:
        kv: dict[str, str] = {}
        for line in blk.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kv[k.strip()] = v.strip()
        if "Error Correction Type" in kv:
            ecc_info = kv["Error Correction Type"]
            continue
        size = kv.get("Size", "No Module Installed")
        if "Locator" not in kv:
            continue
        rated_spd = kv.get("Speed", "n/a")
        conf_spd = kv.get("Configured Memory Speed") or rated_spd
        slots.append({
            "locator": kv.get("Locator", "DIMM"),
            "bank": kv.get("Bank Locator", ""),
            "size": size,
            "type": kv.get("Type", "n/a"),
            "rated_speed": rated_spd,
            "speed": conf_spd,
            "manufacturer": kv.get("Manufacturer", "n/a"),
            "part_number": kv.get("Part Number", "n/a"),
            "serial": kv.get("Serial Number", "n/a"),
            "populated": "no module" not in size.lower(),
        })
    populated = [s for s in slots if s["populated"]]
    banks = {s.get("bank", "") for s in populated if s.get("bank")}
    if len(populated) == 1:
        channels = "Single-channel (1 DIMM populated)"
    elif len(populated) >= 2 and len(banks) >= 2:
        channels = f"Multi-channel likely ({len(populated)} DIMMs across {len(banks)} banks)"
    else:
        channels = f"{len(populated)} DIMM(s) populated (channel layout unconfirmed by controller)"
    return {"available": True, "slots": slots, "ecc": ecc_info, "edac": edac, "channels_hint": channels}


# ---------------------------------------------------------------------------
# GPU & Discrete GPU (Sleep-Safe for FirePro M6100, Optimus, etc.)
# ---------------------------------------------------------------------------
def _pci_runtime_status(dev_path: str) -> str:
    return read(os.path.join(dev_path, "power/runtime_status"), "unknown")


def gpu_static() -> list[dict]:
    rows = []
    for line in run(["lspci", "-mm", "-D"]).splitlines():
        if re.search(r'"(VGA compatible controller|3D controller|Display controller)"', line):
            slot = line.split()[0]
            q = re.findall(r'"([^"]*)"', line)
            if len(q) >= 3:
                dev_sys = f"/sys/bus/pci/devices/{slot}"
                driver = os.path.basename(os.path.realpath(f"{dev_sys}/driver")) if os.path.exists(f"{dev_sys}/driver") else "unbound"
                rstatus = _pci_runtime_status(dev_sys)
                pm_ctrl = read(f"{dev_sys}/power/control", "n/a")
                cur_spd = read(f"{dev_sys}/current_link_speed", "n/a")
                max_spd = read(f"{dev_sys}/max_link_speed", "n/a")
                cur_wid = read(f"{dev_sys}/current_link_width", "n/a")
                max_wid = read(f"{dev_sys}/max_link_width", "n/a")
                vend_id = read(f"{dev_sys}/vendor", "n/a")
                dev_id = read(f"{dev_sys}/device", "n/a")
                boot_vga = read(f"{dev_sys}/boot_vga", "0") == "1"
                is_discrete = (q[0] == "3D controller") or (not boot_vga and "intel" not in q[1].lower())
                rows.append({
                    "Slot": slot,
                    "Class": q[0],
                    "Role": "Discrete GPU" if is_discrete else "Integrated / Primary GPU",
                    "IsDiscrete": is_discrete,
                    "Vendor": q[1],
                    "Device": q[2],
                    "PCI_ID": f"{vend_id}:{dev_id}",
                    "Driver": driver,
                    "PowerState": rstatus,
                    "PMControl": pm_ctrl,
                    "PCIeLink": f"{cur_spd} x{cur_wid}" if cur_spd != "n/a" else "integrated",
                    "MaxPCIeLink": f"{max_spd} x{max_wid}" if max_spd != "n/a" else "integrated",
                })
    return rows


def gpu_capabilities() -> dict:
    """Inspect OpenGL & Vulkan API availability cleanly without forcing GPU heavy workloads."""
    gl = {"available": False, "renderer": "Unavailable", "version": "n/a", "vendor": "n/a"}
    if have("glxinfo"):
        out = run(["glxinfo", "-B"], 5)
        if out:
            gl["available"] = True
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    kl = k.strip().lower()
                    if "opengl renderer string" in kl:
                        gl["renderer"] = v.strip()
                    elif "opengl version string" in kl:
                        gl["version"] = v.strip()
                    elif "opengl vendor string" in kl:
                        gl["vendor"] = v.strip()

    vk = {"available": False, "devices": []}
    if have("vulkaninfo"):
        out = run(["vulkaninfo", "--summary"], 6)
        if out:
            devs = re.findall(r"deviceName\s*=\s*(.+)", out)
            apis = re.findall(r"apiVersion\s*=\s*(.+)", out)
            if devs:
                vk["available"] = True
                vk["devices"] = [{"name": d.strip(), "api": apis[i].strip() if i < len(apis) else "n/a"} for i, d in enumerate(devs)]
    return {"opengl": gl, "vulkan": vk}


def gpu_live(wake_sleeping: bool = False) -> list[dict]:
    """Read live GPU metrics without waking suspended discrete GPUs."""
    out: list[dict] = []
    vendors = {"0x1002": "AMD", "0x8086": "Intel", "0x10de": "NVIDIA"}
    static_map = {g["Slot"]: g for g in gpu_static()}

    nvidia_awake = False
    for card in sorted(glob.glob("/sys/class/drm/card[0-9]")):
        dev = card + "/device"
        real_dev = os.path.basename(os.path.realpath(dev)) if os.path.exists(dev) else ""
        st = static_map.get(real_dev, {})
        is_discrete = st.get("IsDiscrete", False)
        vend_hex = read(dev + "/vendor").lower()
        vend = vendors.get(vend_hex, "GPU")
        rstatus = _pci_runtime_status(dev)
        driver = os.path.basename(os.path.realpath(dev + "/driver")) if os.path.exists(dev + "/driver") else ""

        if vend == "NVIDIA":
            if rstatus == "suspended" and not wake_sleeping:
                out.append({
                    "name": f"NVIDIA GPU ({os.path.basename(card)})",
                    "slot": real_dev,
                    "is_discrete": True,
                    "driver": driver or "nvidia",
                    "power_state": "suspended",
                    "util": None, "mem_used": 0, "mem_total": 0,
                    "temp": None, "fan": None, "power": None, "clock": None, "mem_clock": None,
                    "note": "Discrete GPU asleep (D3cold/suspended) — not woken",
                })
            else:
                nvidia_awake = True
            continue

        if rstatus == "suspended" and not wake_sleeping:
            out.append({
                "name": f"{vend} GPU ({os.path.basename(card)})",
                "slot": real_dev,
                "is_discrete": True,
                "driver": driver or "amdgpu/radeon",
                "power_state": "suspended",
                "util": None, "mem_used": 0, "mem_total": 0,
                "temp": None, "fan": None, "power": None, "clock": None, "mem_clock": None,
                "note": "Discrete GPU asleep (runtime_status=suspended) — preserved sleep state",
            })
            continue

        busy = num(dev + "/gpu_busy_percent")
        freq = num(card + "/gt_cur_freq_mhz") or None
        if freq is None:
            sclk = read(dev + "/pp_dpm_sclk")
            m = re.search(r"(\d+)\s*Mhz\s*\*", sclk, re.I)
            if m:
                freq = float(m.group(1))
        mclk = None
        mclk_raw = read(dev + "/pp_dpm_mclk")
        mm = re.search(r"(\d+)\s*Mhz\s*\*", mclk_raw, re.I)
        if mm:
            mclk = float(mm.group(1))

        temps = glob.glob(dev + "/hwmon/hwmon*/temp1_input")
        temp = num(temps[0]) / 1000.0 if temps and num(temps[0]) is not None else None
        power_uw = glob.glob(dev + "/hwmon/hwmon*/power1_average")
        power_w = num(power_uw[0]) / 1e6 if power_uw and num(power_uw[0]) is not None else None

        if busy is None and freq is None and temp is None and vend != "Intel":
            continue

        out.append({
            "name": f"{vend} GPU ({os.path.basename(card)})",
            "slot": real_dev,
            "is_discrete": is_discrete or (vend != "Intel"),
            "driver": driver or ("i915" if vend == "Intel" else "amdgpu"),
            "power_state": rstatus,
            "util": busy,
            "mem_used": num(dev + "/mem_info_vram_used") or 0,
            "mem_total": num(dev + "/mem_info_vram_total") or 0,
            "temp": temp,
            "fan": None,
            "power": power_w,
            "clock": freq,
            "mem_clock": mclk,
            "note": "Active" if rstatus != "unknown" else "Integrated",
        })

    if nvidia_awake and have("nvidia-smi"):
        q = "name,utilization.gpu,memory.used,memory.total,temperature.gpu,fan.speed,power.draw,clocks.gr,clocks.mem"
        for line in run(["nvidia-smi", f"--query-gpu={q}", "--format=csv,noheader,nounits"], 4).splitlines():
            f = [x.strip() for x in line.split(",")]
            if len(f) < 9:
                continue

            def _f(i: int) -> float | None:
                try:
                    return float(f[i])
                except Exception:
                    return None

            out.append({
                "name": f[0], "slot": "nvidia", "is_discrete": True, "driver": "nvidia", "power_state": "active",
                "util": _f(1), "mem_used": (_f(2) or 0) * 1048576,
                "mem_total": (_f(3) or 0) * 1048576, "temp": _f(4), "fan": _f(5),
                "power": _f(6), "clock": _f(7), "mem_clock": _f(8), "note": "Active",
            })
    return out


# ---------------------------------------------------------------------------
# PCI, USB, Peripherals & Display Diagnostics
# ---------------------------------------------------------------------------
def pci_devices() -> list[list[str]]:
    rows = []
    for line in run(["lspci", "-mm"]).splitlines():
        q = re.findall(r'"([^"]*)"', line)
        if len(q) >= 3:
            rows.append([line.split()[0], q[0], q[1], q[2]])
    return rows


def usb_devices() -> list[list[str]]:
    rows = []
    for line in run(["lsusb"]).splitlines():
        m = re.match(r"Bus (\d+) Device (\d+): ID (\S+) (.*)", line)
        if m:
            rows.append([m.group(1), m.group(2), m.group(3), m.group(4)])
    tracker.record_devices_seen([
        {"key": f"usb:{r[2]}:{r[3][:40]}", "kind": "usb", "name": r[3], "vendor": r[2].split(":")[0], "identifier": r[2], "meta": {"bus": r[0], "dev": r[1]}}
        for r in rows if "root hub" not in r[3].lower()
    ])
    return rows


def peripherals_inventory() -> list[dict]:
    """Comprehensive connected peripheral inventory: USB, Audio, Cameras, Bluetooth, Printers, Input."""
    items: list[dict] = []
    for bus, dev, vidpid, desc in usb_devices():
        if "root hub" in desc.lower():
            continue
        items.append({
            "kind": "USB", "name": desc, "id": vidpid, "bus": f"Bus {bus} Dev {dev}",
            "status": "Connected", "notes": "USB peripheral",
        })
    for line in read("/proc/asound/cards").splitlines():
        m = re.match(r"^\s*(\d+)\s+\[([^\]]+)\]:\s*(.+)", line)
        if m:
            items.append({
                "kind": "Audio", "name": m.group(3).strip(), "id": f"card{m.group(1)} ({m.group(2).strip()})",
                "bus": "ALSA", "status": "Detected", "notes": "Physical speaker/mic test requires user listening check",
            })
    for vdev in sorted(glob.glob("/sys/class/video4linux/video*")):
        items.append({
            "kind": "Camera", "name": read(vdev + "/name", os.path.basename(vdev)),
            "id": os.path.basename(vdev), "bus": "V4L2", "status": "Detected",
            "notes": "Camera optical image quality cannot be verified without capture",
        })
    if have("bluetoothctl"):
        for line in run(["bluetoothctl", "devices"], 3).splitlines():
            m = re.match(r"Device\s+(\S+)\s+(.+)", line)
            if m:
                items.append({
                    "kind": "Bluetooth", "name": m.group(2).strip(), "id": m.group(1),
                    "bus": "Bluetooth", "status": "Paired/Known", "notes": "",
                })
    if have("lpstat"):
        for line in run(["lpstat", "-p"], 3).splitlines():
            m = re.match(r"printer\s+(\S+)\s+(.+)", line)
            if m:
                items.append({
                    "kind": "Printer", "name": m.group(1), "id": "CUPS", "bus": "Spooler",
                    "status": m.group(2).strip(), "notes": "",
                })
    for pb in peripheral_batteries():
        items.append({
            "kind": "Wireless Power", "name": pb["name"], "id": pb["source"], "bus": pb["kind"],
            "status": f"{pb['capacity']:.0f}% ({pb['status']})" if pb.get("capacity") is not None else pb["status"],
            "notes": "Battery reported via HID/UPower",
        })
    return items


def _parse_edid_header(edid_bytes: bytes) -> dict:
    if len(edid_bytes) < 128 or edid_bytes[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
        return {}
    mfg_raw = struct.unpack(">H", edid_bytes[8:10])[0]
    mfg = "".join(chr(((mfg_raw >> shift) & 0x1F) + 64) for shift in (10, 5, 0))
    name = ""
    for off in (54, 72, 90, 108):
        blk = edid_bytes[off:off + 18]
        if blk[:4] == b"\x00\x00\x00\xfc":
            name = blk[5:18].decode("ascii", errors="ignore").strip()
            break
    bpc_bits = (edid_bytes[20] >> 4) & 0x7
    bpc = {1: 6, 2: 8, 3: 10, 4: 12, 5: 14, 6: 16}.get(bpc_bits)
    w_cm = edid_bytes[21]
    h_cm = edid_bytes[22]
    phys = f"{w_cm}x{h_cm} cm" if (w_cm and h_cm) else "n/a"
    return {"manufacturer": mfg, "model": name or "EDID Display", "bpc": bpc, "physical_size": phys}


def displays() -> list[dict]:
    items: list[dict] = []
    for drm in sorted(glob.glob("/sys/class/drm/card*-*")):
        if read(drm + "/status") != "connected":
            continue
        conn = os.path.basename(drm)
        modes = read(drm + "/modes").splitlines()
        edid_info: dict = {}
        try:
            edid_bytes = Path(drm + "/edid").read_bytes()
            edid_info = _parse_edid_header(edid_bytes)
        except Exception:
            pass
        card_name = conn.split("-")[0]
        gpu_drv = os.path.basename(os.path.realpath(f"/sys/class/drm/{card_name}/device/driver")) if os.path.exists(f"/sys/class/drm/{card_name}/device/driver") else "unknown"
        items.append({
            "connector": conn,
            "gpu_driver": gpu_drv,
            "manufacturer": edid_info.get("manufacturer", "Unknown"),
            "model": edid_info.get("model", conn),
            "resolution": modes[0] if modes else "Unknown",
            "supported_modes": ", ".join(modes[:6]) if modes else "Unknown",
            "refresh_hz": None,
            "bpc": edid_info.get("bpc"),
            "physical_size": edid_info.get("physical_size", "n/a"),
            "hdr": "Unknown (compositor/DRM)",
            "dpms": read(drm + "/dpms", "On"),
            "note": "Physical dead pixels / backlight bleed / burn-in require visual user inspection.",
        })

    if have("xrandr"):
        xr = run(["xrandr", "--current"], 4)
        cur_conn = None
        for line in xr.splitlines():
            m = re.match(r"^(\S+)\s+connected(?:\s+primary)?\s+(\d+x\d+\+\d+\+\d+|\d+x\d+)", line)
            if m:
                cur_conn = m.group(1)
                for it in items:
                    if cur_conn in it["connector"]:
                        it["geometry"] = m.group(2)
            elif cur_conn and "*" in line:
                rm = re.search(r"(\d+\.\d+)\*", line)
                if rm:
                    hz = float(rm.group(1))
                    for it in items:
                        if cur_conn in it["connector"]:
                            it["refresh_hz"] = hz
                    if not items:
                        items.append({
                            "connector": cur_conn, "gpu_driver": "xrandr",
                            "manufacturer": "Unknown", "model": cur_conn,
                            "resolution": line.strip().split()[0], "supported_modes": line.strip().split()[0],
                            "refresh_hz": hz, "bpc": None, "physical_size": "n/a",
                            "hdr": "Unknown", "dpms": "On",
                            "note": "Physical pixel defects require visual inspection.",
                        })
                cur_conn = None
    return items


# ---------------------------------------------------------------------------
# Extreme Sensor Engine (lm-sensors, hwmon, dell_smm, coretemp, thermal_zone)
# ---------------------------------------------------------------------------
def sensors() -> tuple[list[dict], list[dict]]:
    temps: list[dict] = []
    fans: list[dict] = []
    seen_temp: set[tuple[str, str]] = set()
    seen_fan: set[tuple[str, str]] = set()

    if psutil is not None:
        try:
            for chip, entries in psutil.sensors_temperatures().items():
                for e in entries:
                    lbl = e.label or "temp"
                    seen_temp.add((chip, lbl))
                    temps.append({
                        "chip": chip, "label": lbl, "current": float(e.current),
                        "high": float(e.high) if e.high else None,
                        "critical": float(e.critical) if e.critical else None,
                        "source": "hwmon",
                    })
        except Exception:
            pass
        try:
            for chip, entries in psutil.sensors_fans().items():
                for e in entries:
                    lbl = e.label or "fan"
                    seen_fan.add((chip, lbl))
                    fans.append({"chip": chip, "label": lbl, "rpm": float(e.current), "source": "hwmon"})
        except Exception:
            pass

    for hm in sorted(glob.glob("/sys/class/hwmon/hwmon*")):
        chip = read(hm + "/name", os.path.basename(hm))
        dev_link = hm + "/device"
        if os.path.exists(dev_link + "/power/runtime_status") and _pci_runtime_status(dev_link) == "suspended":
            continue
        for tin in sorted(glob.glob(hm + "/temp*_input")):
            idx = re.search(r"temp(\d+)_input$", tin).group(1)
            lbl = read(f"{hm}/temp{idx}_label", f"{chip} temp{idx}")
            if (chip, lbl) in seen_temp:
                continue
            val = num(tin)
            if val is None:
                continue
            cur = val / 1000.0 if val > 200 else val
            mx = num(f"{hm}/temp{idx}_max")
            cr = num(f"{hm}/temp{idx}_crit")
            seen_temp.add((chip, lbl))
            temps.append({
                "chip": chip, "label": lbl, "current": round(cur, 1),
                "high": round(mx / 1000.0, 1) if mx else None,
                "critical": round(cr / 1000.0, 1) if cr else None,
                "source": "sysfs-hwmon",
            })
        for fin in sorted(glob.glob(hm + "/fan*_input")):
            idx = re.search(r"fan(\d+)_input$", fin).group(1)
            lbl = read(f"{hm}/fan{idx}_label", f"{chip} fan{idx}")
            if (chip, lbl) in seen_fan:
                continue
            rpm = num(fin)
            if rpm is None:
                continue
            seen_fan.add((chip, lbl))
            fans.append({"chip": chip, "label": lbl, "rpm": float(rpm), "source": "sysfs-hwmon"})

    for tz in sorted(glob.glob("/sys/class/thermal/thermal_zone*")):
        chip = read(tz + "/type", os.path.basename(tz))
        val = num(tz + "/temp")
        if val is None or (chip, "zone") in seen_temp:
            continue
        cur = val / 1000.0 if val > 200 else val
        if not any(t["chip"] == chip for t in temps):
            temps.append({"chip": chip, "label": "zone", "current": round(cur, 1), "high": None, "critical": None, "source": "thermal_zone"})

    return temps, fans


def sensors_with_history(hours: float = 24.0) -> tuple[list[dict], list[dict]]:
    temps, fans = sensors()
    hist = tracker.query_sensor_stats(hours)
    settings = tracker.get_settings()
    warn_c = float(settings.get("temp_warn_c", 80.0))
    crit_c = float(settings.get("temp_crit_c", 92.0))
    for t in temps:
        key = f"{t['chip']}:{t['label']}"
        h = hist.get(key, {})
        t["min"] = h.get("min", t["current"])
        t["avg"] = h.get("avg", t["current"])
        t["max"] = h.get("max", t["current"])
        cur = t["current"]
        crit = t["critical"] or crit_c
        high = t["high"] or warn_c
        t["status"] = "CRITICAL" if cur >= crit - 2 else ("WARNING" if cur >= high else "GOOD")
    return temps, fans


# ---------------------------------------------------------------------------
# Battery & Wireless Peripheral Batteries
# ---------------------------------------------------------------------------
def battery() -> list[dict]:
    res = []
    ac_online = None
    for d in sorted(glob.glob("/sys/class/power_supply/*")):
        if read(d + "/type") == "Mains":
            ac_online = read(d + "/online") == "1"
    for d in sorted(glob.glob("/sys/class/power_supply/*")):
        if read(d + "/type") != "Battery" or read(d + "/scope") == "Device":
            continue

        def g(n: str) -> float | None:
            return num(f"{d}/{n}")

        full, design, now = g("energy_full"), g("energy_full_design"), g("energy_now")
        unit = "Wh"
        rate = g("power_now")
        if full is None:
            full, design, now = g("charge_full"), g("charge_full_design"), g("charge_now")
            unit = "Ah"
            rate = g("current_now")
        status = read(d + "/status", "Unknown")
        health = (full / design * 100) if full and design else None
        time_h = None
        if rate and now is not None and full:
            if status == "Discharging":
                time_h = now / rate
            elif status == "Charging":
                time_h = (full - now) / rate
        volt = g("voltage_now")
        curr_a = (g("current_now") / 1e6) if g("current_now") is not None else None
        res.append({
            "name": os.path.basename(d), "status": status, "capacity": g("capacity"),
            "health": health, "wear": (100 - health) if health is not None else None,
            "cycles": (g("cycle_count") or None), "technology": read(d + "/technology", "n/a"),
            "manufacturer": read(d + "/manufacturer", "n/a"), "model": read(d + "/model_name", "n/a"),
            "serial": read(d + "/serial_number", "n/a"),
            "voltage": volt / 1e6 if volt else None,
            "current_a": curr_a,
            "power_w": (rate / 1e6) if rate and unit == "Wh" else (round((volt / 1e6) * curr_a, 2) if volt and curr_a else None),
            "design": design / 1e6 if design else None, "full": full / 1e6 if full else None,
            "now": now / 1e6 if now is not None else None, "unit": unit, "time_h": time_h,
            "temp": (g("temp") / 10) if g("temp") is not None else None, "ac": ac_online,
        })
    return res


def battery_verdict(b: dict) -> str:
    h = b.get("health")
    if h is None:
        return "Unknown"
    return "Excellent" if h >= 90 else "Good" if h >= 80 else "Fair" if h >= 60 else "Poor - consider replacing"


def peripheral_batteries() -> list[dict]:
    items = []
    for d in sorted(glob.glob("/sys/class/power_supply/*")):
        if read(d + "/scope") == "Device" or "hid" in os.path.basename(d).lower():
            items.append({
                "name": read(d + "/model_name") or os.path.basename(d),
                "kind": "Wireless / HID",
                "capacity": num(d + "/capacity"),
                "status": read(d + "/status", "Connected"),
                "source": "sysfs",
            })
    if have("upower"):
        for path in run(["upower", "-e"], 4).splitlines():
            if "battery_" in path or "BAT" in path or "line_power" in path:
                continue
            info = run(["upower", "-i", path], 4)
            if not info:
                continue
            pct = re.search(r"percentage:\s+(\d+)%", info)
            model = re.search(r"model:\s+(.+)", info)
            if pct:
                items.append({
                    "name": model.group(1).strip() if model else os.path.basename(path),
                    "kind": "Wireless / UPower",
                    "capacity": float(pct.group(1)),
                    "status": "Connected",
                    "source": "upower",
                })
    return items


# ---------------------------------------------------------------------------
# Storage, Filesystems, RAID/LVM & SMART
# ---------------------------------------------------------------------------
def disks() -> list[dict]:
    rows, seen = [], set()
    if psutil is not None:
        for p in psutil.disk_partitions(all=False):
            if p.fstype in ("squashfs", "tmpfs", "devtmpfs", "overlay", "") or p.mountpoint.startswith("/snap"):
                continue
            key = (p.device, p.mountpoint)
            if key in seen:
                continue
            seen.add(key)
            try:
                u = psutil.disk_usage(p.mountpoint)
                sv = os.statvfs(p.mountpoint)
                inode_pct = ((sv.f_files - sv.f_ffree) / sv.f_files * 100.0) if sv.f_files else 0.0
            except Exception:
                continue
            rows.append({
                "device": p.device, "mount": p.mountpoint, "fstype": p.fstype, "opts": p.opts,
                "total": u.total, "used": u.used, "free": u.free, "percent": u.percent,
                "inode_pct": round(inode_pct, 1),
            })
    else:
        for line in run(["df", "-B1", "-T", "-P"]).splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 7 and cols[1] not in ("tmpfs", "devtmpfs", "squashfs"):
                rows.append({
                    "device": cols[0], "mount": cols[6], "fstype": cols[1], "opts": "rw",
                    "total": int(cols[2]), "used": int(cols[3]), "free": int(cols[4]),
                    "percent": float(cols[5].rstrip("%")), "inode_pct": 0.0,
                })
    return rows


def storage_raid_lvm() -> dict:
    mdstat = read("/proc/mdstat")
    raid = [l.strip() for l in mdstat.splitlines() if l.strip() and not l.startswith("Personalities") and not l.startswith("unused")]
    lvs = run(["lvs", "--noheadings", "-o", "lv_name,vg_name,lv_size,lv_attr"], 4).splitlines() if have("lvs") else []
    return {"raid": raid, "lvm": [l.strip() for l in lvs if l.strip()]}


def block_devices() -> list[list[str]]:
    out = run(["lsblk", "-J", "-d", "-o", "NAME,SIZE,TYPE,MODEL,ROTA,TRAN,SERIAL"])
    rows = []
    try:
        for d in json.loads(out)["blockdevices"]:
            if d.get("type") != "disk" or str(d.get("name", "")).startswith(VIRTUAL_DISK_PREFIXES):
                continue            # zram (compressed RAM), loop, ram and network block devices are not physical drives
            rota = d.get("rota")
            kind = "NVMe SSD" if (d.get("tran") == "nvme") else ("HDD" if str(rota) in ("1", "True", "true") else "SSD")
            rows.append([
                d.get("name"), (d.get("model") or "").strip(), d.get("size"),
                kind, d.get("tran") or "", d.get("serial") or "",
            ])
    except Exception:
        pass
    return rows


def smart_details(allow_prompt: bool = False) -> list[dict]:
    """Read SMART & NVMe attributes for physical block devices (root-cached or sysfs)."""
    drives = block_devices()
    out = []
    for name, model, size, kind, tran, serial in drives:
        dev_path = f"/dev/{name}"
        entry = {
            "disk": name, "device": dev_path, "model": model or name, "size": size,
            "kind": kind, "interface": tran, "serial": serial, "firmware": "n/a",
            "smart_passed": None, "temp_c": None, "power_on_hours": None,
            "reallocated": None, "pending_sectors": None, "wear_pct": None,
            "available_spare": None, "media_errors": None, "unsafe_shutdowns": None,
            "attributes": [], "selftest_log": [],
            "note": "SMART requires root privileges",
        }
        for hm in glob.glob(f"/sys/block/{name}/device/hwmon/hwmon*/temp1_input"):
            val = num(hm)
            if val is not None:
                entry["temp_c"] = round(val / 1000.0, 1)

        priv = PH.run_privileged("smartctl_info", device=dev_path, ttl=300.0, allow_prompt=allow_prompt)
        if priv.get("ok") and priv.get("stdout"):
            try:
                js = json.loads(priv["stdout"]) or {}
                entry["firmware"] = js.get("firmware_version", "n/a")
                smart_st = js.get("smart_status") or {}
                entry["smart_passed"] = smart_st.get("passed")
                temp_obj = js.get("temperature") or {}
                if isinstance(temp_obj, dict) and temp_obj.get("current") is not None:
                    entry["temp_c"] = temp_obj["current"]
                pot_obj = js.get("power_on_time") or {}
                if isinstance(pot_obj, dict) and pot_obj.get("hours") is not None:
                    entry["power_on_hours"] = pot_obj["hours"]
                nv = js.get("nvme_smart_health_information_log") or {}
                if isinstance(nv, dict) and nv:
                    entry["wear_pct"] = nv.get("percentage_used")
                    entry["available_spare"] = nv.get("available_spare")
                    entry["media_errors"] = nv.get("media_errors")
                    entry["unsafe_shutdowns"] = nv.get("unsafe_shutdowns")
                    entry["temp_c"] = nv.get("temperature", entry["temp_c"])
                    entry["power_on_hours"] = nv.get("power_on_hours", entry["power_on_hours"])
                ata_tbl = (js.get("ata_smart_attributes") or {}).get("table") or []
                for attr in ata_tbl:
                    if not isinstance(attr, dict):
                        continue
                    aid = attr.get("id")
                    aname = attr.get("name", "")
                    raw_obj = attr.get("raw") or {}
                    raw_val = raw_obj.get("value") if isinstance(raw_obj, dict) else None
                    if aid == 5 or "reallocated" in aname.lower():
                        entry["reallocated"] = (entry["reallocated"] or 0) + int(raw_val or 0)
                    if aid in (197, 198) or "pending" in aname.lower():
                        entry["pending_sectors"] = (entry["pending_sectors"] or 0) + int(raw_val or 0)
                    entry["attributes"].append({
                        "id": aid, "name": aname, "value": attr.get("value"),
                        "worst": attr.get("worst"), "thresh": attr.get("thresh"),
                        "raw": raw_obj.get("string") if isinstance(raw_obj, dict) else str(raw_val or ""),
                    })
                st_log = ((js.get("ata_smart_self_test_log") or {}).get("standard") or {}).get("table") or []
                for st in st_log[:5]:
                    if not isinstance(st, dict):
                        continue
                    entry["selftest_log"].append({
                        "type": (st.get("type") or {}).get("string", "Test"),
                        "status": (st.get("status") or {}).get("string", ""),
                        "hours": st.get("lifetime_hours", ""),
                    })
                entry["note"] = "SMART read verified"
            except Exception:
                pass
        out.append(entry)
    return out


def big_dirs(path: str | Path | None = None, n: int = 20) -> list:
    target = str(path or HOME)
    rows = []
    for line in run(["du", "-x", "-d", "1", "-B1", target], 60).splitlines():
        try:
            size, p = line.split("\t", 1)
            if p.rstrip("/") != target.rstrip("/"):
                rows.append([p, (fmt_bytes(int(size)), int(size))])
        except ValueError:
            continue
    rows.sort(key=lambda r: -r[1][1])
    return rows[:n]


# ---------------------------------------------------------------------------
# Network, Adaptive Bitrates, Connectivity, Ports & Authorized LAN Scan
# ---------------------------------------------------------------------------
class NetMonitor:
    def __init__(self):
        self.last = None
        self.t = None

    def sample(self) -> dict:
        now = time.time()
        res = {"down": 0.0, "up": 0.0, "per": {}, "totals": {
            "bytes_sent": 0, "bytes_recv": 0, "packets_sent": 0, "packets_recv": 0,
            "errin": 0, "errout": 0, "dropin": 0, "dropout": 0,
        }}
        if psutil is None:
            return res
        per = psutil.net_io_counters(pernic=True)
        tot = res["totals"]
        for nic, c in per.items():
            if nic == "lo":
                continue
            for k in tot:
                tot[k] += getattr(c, k)
            if self.last and nic in self.last:
                dt = max(now - self.t, 0.001)
                d = max(0.0, (c.bytes_recv - self.last[nic].bytes_recv) / dt)
                u = max(0.0, (c.bytes_sent - self.last[nic].bytes_sent) / dt)
                res["down"] += d
                res["up"] += u
                res["per"][nic] = (d, u)
        self.last, self.t = per, now
        return res


def net_interfaces() -> list:
    if psutil is None:
        return []
    rows = []
    stats = psutil.net_if_stats()
    counters = psutil.net_io_counters(pernic=True)
    for name, addrs in psutil.net_if_addrs().items():
        v4 = ", ".join(a.address for a in addrs if a.family == socket.AF_INET)
        v6 = ", ".join(a.address.split("%")[0] for a in addrs if a.family == socket.AF_INET6)
        mac = ", ".join(a.address for a in addrs if a.family == psutil.AF_LINK)
        st = stats.get(name)
        c = counters.get(name)
        rows.append([
            name, "UP" if st and st.isup else "DOWN",
            f"{st.speed} Mbps" if st and st.speed else "-", st.mtu if st else "",
            v4, v6, mac,
            (fmt_bytes(c.bytes_recv), c.bytes_recv) if c else "",
            (fmt_bytes(c.bytes_sent), c.bytes_sent) if c else "",
        ])
    return rows


_LAT_CACHE: tuple[float, dict | None] = (0.0, None)


def net_latency_probe() -> dict:
    global _LAT_CACHE
    now = time.time()
    if _LAT_CACHE[1] is not None and (now - _LAT_CACHE[0]) < 15.0:
        return dict(_LAT_CACHE[1])
    route = run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", route)
    gw = m.group(1) if m else None
    if not gw:
        res = {"gateway": None, "latency_ms": None, "jitter_ms": None, "loss_pct": None}
        _LAT_CACHE = (now, res)
        return dict(res)
    out = run(["ping", "-c", "2", "-W", "1", gw], 4)
    loss_m = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", out)
    rtt_m = re.search(r"rtt [^=]+=\s*[\d.]+/([\d.]+)/[\d.]+/([\d.]+)", out)
    res = {
        "gateway": gw,
        "latency_ms": float(rtt_m.group(1)) if rtt_m else None,
        "jitter_ms": float(rtt_m.group(2)) if rtt_m else None,
        "loss_pct": float(loss_m.group(1)) if loss_m else None,
    }
    _LAT_CACHE = (now, res)
    return dict(res)


def net_connectivity_probe() -> dict:
    """Measure DNS resolution latency and internet reachability without mutating global socket timeout.

    Privacy: does nothing (and contacts nobody) unless the user enabled "Allow internet checks" in Settings.
    """
    try:
        allowed = bool(tracker.get_settings().get("allow_internet_checks", False))
    except Exception:
        allowed = False
    if not allowed:
        return {"disabled": True, "dns_ok": None, "dns_ms": None, "internet_ok": None, "internet_ping_ms": None}
    t0 = time.monotonic()
    dns_ok = False
    dns_ms = None
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(socket.getaddrinfo, "deb.debian.org", 80)
            fut.result(timeout=2.5)
        dns_ms = round((time.monotonic() - t0) * 1000.0, 1)
        dns_ok = True
    except Exception:
        pass
    inet_out = run(["ping", "-c", "2", "-W", "1", "1.1.1.1"], 4)
    inet_m = re.search(r"rtt [^=]+=\s*[\d.]+/([\d.]+)/", inet_out)
    return {
        "dns_ok": dns_ok,
        "dns_ms": dns_ms,
        "internet_ok": bool(inet_m),
        "internet_ping_ms": float(inet_m.group(1)) if inet_m else None,
    }


def net_extra() -> dict[str, str]:
    d: dict[str, str] = {}
    route = run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", route)
    d["Default gateway"] = m.group(1) if m else "none"
    d["Default interface"] = m.group(2) if m else "none"
    d["DNS servers"] = ", ".join(re.findall(r"^nameserver\s+(\S+)", read("/etc/resolv.conf"), re.M)) or "n/a"
    d["Hostname"] = socket.gethostname()
    lat = net_latency_probe()
    if lat["latency_ms"] is not None:
        jit = f", jitter {lat['jitter_ms']:.1f} ms" if lat.get("jitter_ms") is not None else ""
        d["Gateway latency"] = f"{lat['latency_ms']:.1f} ms ({lat['loss_pct']:.0f}% loss{jit})"
    conn = net_connectivity_probe()
    if conn.get("disabled"):
        d["Internet checks"] = "Off (privacy default) — enable in Settings to test DNS and internet reachability"
    else:
        d["DNS resolution"] = f"OK ({conn['dns_ms']} ms)" if conn["dns_ok"] else "Unavailable / Offline"
        d["Internet reachability (1.1.1.1)"] = f"OK ({conn['internet_ping_ms']} ms)" if conn["internet_ok"] else "Unreachable"
    if have("nmcli"):
        for line in run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,RATE,SECURITY", "dev", "wifi"], 6).splitlines():
            if line.startswith("yes:"):
                parts = line[4:].rsplit(":", 3)
                if len(parts) == 4:
                    d["Wi-Fi network"] = parts[0]
                    d["Wi-Fi signal"] = parts[1] + "%"
                    d["Wi-Fi rate"] = parts[2]
                    d["Wi-Fi security"] = parts[3] or "OPEN (no encryption!)"
                break
    if have("iw"):
        iw_out = run(["iw", "dev"], 3)
        ch = re.search(r"channel\s+(\d+)\s+\((\d+\s+MHz)\)", iw_out)
        if ch:
            d["Wi-Fi channel / freq"] = f"Ch {ch.group(1)} ({ch.group(2)})"
    if d["Default interface"] != "none" and have("ethtool"):
        eth = run(["ethtool", d["Default interface"]], 3)
        spd = re.search(r"Speed:\s*(\S+)", eth)
        dup = re.search(r"Duplex:\s*(\S+)", eth)
        if spd:
            d["Link physical speed"] = f"{spd.group(1)} ({dup.group(1) if dup else ''})".strip()
    return d


def _pname(pid: int | None, cache: dict) -> str:
    if pid is None:
        return "(other user - unlock root to see)"
    if pid not in cache:
        try:
            cache[pid] = psutil.Process(pid).name() if psutil else str(pid)
        except Exception:
            cache[pid] = "?"
    return cache[pid]


def _all_conns():
    if psutil is None:
        return []
    try:
        return psutil.net_connections(kind="inet")
    except Exception:
        return []


def connections() -> list[dict]:
    cache, rows = {}, []
    for c in _all_conns():
        if c.status != "ESTABLISHED" or not c.laddr or not c.raddr:
            continue
        try:
            ext = ipaddress.ip_address(c.raddr.ip).is_global
        except ValueError:
            ext = False
        rows.append({
            "proto": "TCP" if c.type == socket.SOCK_STREAM else "UDP",
            "local": f"{c.laddr.ip}:{c.laddr.port}",
            "remote": f"{c.raddr.ip}:{c.raddr.port}",
            "pid": c.pid,
            "process": _pname(c.pid, cache),
            "external": ext,
        })
    return rows


RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 69: "TFTP", 111: "RPC", 135: "RPC", 139: "NetBIOS",
    445: "SMB", 512: "rexec", 513: "rlogin", 514: "rsh", 2049: "NFS",
    3389: "RDP", 5900: "VNC", 6379: "Redis", 27017: "MongoDB",
    3306: "MySQL", 5432: "PostgreSQL", 9200: "Elasticsearch",
}


def listening() -> list[dict]:
    cache, rows, seen = {}, [], set()
    for c in _all_conns():
        if not c.laddr:
            continue
        is_tcp = c.type == socket.SOCK_STREAM
        if not ((is_tcp and c.status == psutil.CONN_LISTEN) or (not is_tcp and not c.raddr)):
            continue
        ip, port = c.laddr.ip, c.laddr.port
        key = (is_tcp, ip, port)
        if key in seen:
            continue
        seen.add(key)
        local = ip.startswith("127.") or ip == "::1"
        exposed = ip in ("0.0.0.0", "::") or (not local)
        try:
            svc = socket.getservbyport(port, "tcp" if is_tcp else "udp")
        except OSError:
            svc = RISKY_PORTS.get(port, "")
        level = "ok" if local else ("high" if (port in RISKY_PORTS and is_tcp) else ("low" if is_tcp else None))
        rows.append({
            "proto": "TCP" if is_tcp else "UDP", "address": ip, "port": port, "service": svc,
            "scope": "Localhost only" if local else "Remotely reachable",
            "exposed": exposed, "pid": c.pid, "process": _pname(c.pid, cache),
            "tested": True, "level": level,
        })
    rows.sort(key=lambda r: (not r["exposed"], r["port"]))
    return rows


_OUI: dict[str, str] | None = None


def oui_vendor(mac: str) -> str:
    global _OUI
    if _OUI is None:
        _OUI = {}
        for path in ("/usr/share/nmap/nmap-mac-prefixes", "/usr/share/ieee-data/oui.txt", "/var/lib/ieee-data/oui.txt"):
            if not os.path.exists(path):
                continue
            try:
                with open(path, errors="ignore") as f:
                    for line in f:
                        if path.endswith("prefixes"):
                            if len(line) > 7 and not line.startswith("#"):
                                _OUI[line[:6].upper()] = line[7:].strip()
                        else:
                            m = re.match(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.+)$", line)
                            if m:
                                _OUI[m.group(1)] = m.group(2).strip()
            except Exception:
                pass
            if _OUI:
                break
    return _OUI.get(mac.upper().replace(":", "")[:6], "")


def is_random_mac(mac: str) -> bool:
    try:
        return bool(int(mac[1], 16) & 2)
    except Exception:
        return False


def local_network() -> dict | None:
    if psutil is None:
        return None
    route = run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"default via (\S+) dev (\S+)", route)
    if not m:
        return None
    gw, iface = m.group(1), m.group(2)
    for a in psutil.net_if_addrs().get(iface, []):
        if a.family == socket.AF_INET and a.netmask:
            net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
            if net.prefixlen < 22:
                net = ipaddress.ip_network(f"{a.address}/24", strict=False)
            return {"net": net, "me": a.address, "gw": gw, "iface": iface}
    return None


DEVICE_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 548, 631, 1900, 3306, 3389, 5900, 8000, 8080, 8443, 9100]


def lan_scan(deep: bool = True) -> dict:
    info = local_network()
    if not info:
        return {"error": "No active network connection.", "devices": []}
    net = info["net"]
    hosts = [str(h) for h in net.hosts()]

    def ping(ip: str):
        subprocess.run(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, hosts))

    devices = {}
    for line in run(["ip", "neigh", "show"]).splitlines():
        m = re.match(r"(\S+) dev \S+ lladdr (\S+) (\S+)", line)
        if m and m.group(3) not in ("FAILED", "INCOMPLETE"):
            try:
                if ipaddress.ip_address(m.group(1)) in net:
                    devices[m.group(1)] = m.group(2)
            except ValueError:
                pass
    my_mac = ""
    if psutil:
        for a in psutil.net_if_addrs().get(info["iface"], []):
            if a.family == psutil.AF_LINK:
                my_mac = a.address
    devices[info["me"]] = my_mac

    def resolve(ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""

    def port_scan(ip: str) -> list[int]:
        open_ports = []
        for p in DEVICE_PORTS:
            s = socket.socket()
            s.settimeout(0.35)
            try:
                if s.connect_ex((ip, p)) == 0:
                    open_ports.append(p)
            except Exception:
                pass
            finally:
                s.close()
        return open_ports

    ips = sorted(devices, key=lambda x: ipaddress.ip_address(x))
    with ThreadPoolExecutor(32) as ex:
        names = dict(zip(ips, ex.map(resolve, ips)))
        ports = dict(zip(ips, ex.map(port_scan, ips))) if deep else {ip: [] for ip in ips}

    rows = []
    persist = []
    for ip in ips:
        mac = devices[ip]
        vendor = oui_vendor(mac) if mac else ""
        flags, level = [], None
        if ip == info["me"]:
            flags.append("This device")
        if ip == info["gw"]:
            flags.append("Gateway/router")
        if mac and is_random_mac(mac):
            flags.append("Randomised MAC")
        risky = [f"{p} ({RISKY_PORTS[p]})" for p in ports[ip] if p in RISKY_PORTS]
        if risky:
            flags.append("Risky open: " + ", ".join(risky))
            level = "high"
        rows.append({
            "ip": ip, "mac": mac, "vendor": vendor, "host": names[ip],
            "ports": ", ".join(str(p) for p in ports[ip]), "flags": "; ".join(flags), "level": level,
        })
        persist.append({
            "key": f"lan:{mac or ip}", "kind": "lan",
            "name": names[ip] or ip, "vendor": vendor, "identifier": mac or ip,
            "meta": {"ip": ip, "ports": ports[ip]},
        })
    tracker.record_devices_seen(persist)
    return {"network": str(net), "gateway": info["gw"], "iface": info["iface"], "devices": rows}


# ---------------------------------------------------------------------------
# Startup, Services, Cron, Boot & Kernel Modules
# ---------------------------------------------------------------------------
RISKY_CMD = re.compile(
    r"(curl|wget)[^|;]*\|\s*(sh|bash)|base64\s+-d|/dev/tcp/|nc\s+(-\w+\s+)*-e|bash\s+-i|"
    r"python\S*\s+-c\s+.*(socket|exec)|/tmp/|/dev/shm/|/var/tmp/", re.I,
)


def cmd_risk(cmd: str) -> bool:
    return bool(cmd and RISKY_CMD.search(cmd))


def autostart_items() -> list[dict]:
    rows = []
    for base, scope in ((HOME / ".config/autostart", "User"), (Path("/etc/xdg/autostart"), "System")):
        if not base.is_dir():
            continue
        for f in sorted(base.glob("*.desktop")):
            cp = configparser.ConfigParser(interpolation=None, strict=False)
            try:
                cp.read(f, encoding="utf-8")
                e = cp["Desktop Entry"]
            except Exception:
                continue
            hidden = e.get("Hidden", "false").lower() == "true" or e.get("X-GNOME-Autostart-enabled", "true").lower() == "false"
            cmd = e.get("Exec", "")
            rows.append({"name": e.get("Name", f.stem), "command": cmd, "scope": scope, "enabled": not hidden, "file": str(f), "risky": cmd_risk(cmd)})
    return rows


def systemd_units(kind: str = "service", user: bool = False) -> list[dict]:
    if not have("systemctl"):
        return []
    base = ["systemctl"] + (["--user"] if user else [])
    enabled = run(base + ["list-unit-files", f"--type={kind}", "--state=enabled", "--no-legend", "--no-pager"], 15)
    units = {l.split()[0] for l in enabled.splitlines() if l.strip()}
    info = {}
    for l in run(base + ["list-units", f"--type={kind}", "--all", "--no-legend", "--no-pager", "--plain"], 15).splitlines():
        p = l.split(None, 4)
        if len(p) >= 4:
            info[p[0]] = (p[2], p[3], p[4] if len(p) > 4 else "")
    rows = []
    for u in sorted(units):
        act, sub, desc = info.get(u, ("inactive", "dead", ""))
        rows.append({"unit": u, "active": act, "sub": sub, "desc": desc, "level": "high" if act == "failed" else None})
    return rows


def cron_jobs() -> list:
    rows = []
    cmd = ["crontab", "-l"]
    if os.geteuid() == 0 and tracker.TARGET_UID > 0 and tracker.USER_NAME:
        cmd = ["crontab", "-u", tracker.USER_NAME, "-l"]
    for line in run(cmd).splitlines():
        if line.strip() and not line.startswith("#"):
            rows.append(["User crontab", line.strip(), cmd_risk(line)])
    for f in ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*")):
        for line in read(f).splitlines():
            s = line.strip()
            if s and not s.startswith("#") and not re.match(r"^[A-Z_]+=", s):
                rows.append([f, s, cmd_risk(s)])
    for period in ("hourly", "daily", "weekly", "monthly"):
        for f in sorted(glob.glob(f"/etc/cron.{period}/*")):
            rows.append([f"cron.{period}", os.path.basename(f), False])
    return rows


def kernel_modules() -> list[dict]:
    rows = []
    for line in read("/proc/modules").splitlines():
        p = line.split()
        if len(p) >= 3:
            rows.append({"module": p[0], "size_bytes": int(p[1]) if p[1].isdigit() else 0, "instances": int(p[2]) if p[2].isdigit() else 0, "state": p[4] if len(p) > 4 else "Live"})
    return rows


_TOK = r"\d+(?:\.\d+)?(?:ms|min|us|s|h)"


def _to_sec(txt: str) -> float:
    total = 0.0
    for v, u in re.findall(r"(\d+(?:\.\d+)?)(ms|min|us|s|h)", txt):
        total += float(v) * {"us": 1e-6, "ms": 1e-3, "s": 1, "min": 60, "h": 3600}[u]
    return total


def boot_info() -> dict:
    res: dict = {"segments": [], "total": None, "blame": [], "failed": []}
    if not have("systemd-analyze"):
        return res
    t = run(["systemd-analyze", "time", "--no-pager"], 15)
    for m in re.finditer(rf"((?:{_TOK}\s*)+)\((firmware|loader|kernel|initrd|userspace)\)", t):
        res["segments"].append((m.group(2), _to_sec(m.group(1))))
    m = re.search(rf"=\s*((?:{_TOK}\s*)+)", t)
    if m:
        res["total"] = _to_sec(m.group(1))
    elif res["segments"]:
        res["total"] = sum(s for _, s in res["segments"])
    for line in run(["systemd-analyze", "blame", "--no-pager"], 20).splitlines()[:25]:
        m = re.match(rf"^\s*((?:{_TOK}\s*)+?)\s+(\S+)$", line)
        if m:
            res["blame"].append((_to_sec(m.group(1)), m.group(2)))
    res["failed"] = boot_failed_units()
    return res


# ---------------------------------------------------------------------------
# Processes & Investigation Signals
# ---------------------------------------------------------------------------
MINERS = {
    "xmrig", "minerd", "cpuminer", "kdevtmpfsi", "kinsing", "cgminer",
    "bfgminer", "ethminer", "nbminer", "t-rex", "phoenixminer", "lolminer",
}
HIDDEN_OK = (
    "/.local/share/", "/.cache/", "/.var/app/", "/.config/", "/.cargo/", "/.nvm/",
    "/.vscode", "/.mozilla", "/.steam", "/.pyenv", "/.rustup", "/.local/lib", "/.npm/", "/.local/bin",
)


def assess(name: str, exe: str, cmd: str, user: str, cpu: float, listening_port: bool) -> tuple[str | None, str]:
    reasons, score = [], 0

    def add(s: int, why: str):
        nonlocal score
        score = max(score, s)
        reasons.append(why)

    low = (name or "").lower()
    exe = exe or ""
    if low in MINERS or any(m in cmd.lower() for m in ("xmrig", "stratum+tcp", "--donate-level")):
        add(3, "Matches known crypto-miner pattern")
    if "(deleted)" in exe:
        add(3, "Executable deleted while process still running")
    if "memfd:" in exe:
        add(2, "Runs from memory-backed descriptor (memfd) — common for Docker, Flatpak, runc and browsers; verify only if unexpected")
    if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        add(3 if (user == "root" or listening_port) else 2, "Runs from temporary folder")
    if exe and re.match(r"^(kworker|ksoftirqd|kthreadd|migration|rcu_)", low):
        add(3, "User-space binary named like a kernel thread")
    if cmd_risk(cmd) and not exe.startswith(("/usr/", "/opt/", "/snap/")):
        add(3, "Command line matches download-and-execute pattern")
    if user == "root" and exe.startswith("/home/"):
        add(2, "Runs as root from a home folder")
    if exe.startswith("/home/") and re.search(r"/\.[^/]+/", exe) and not any(ok in exe for ok in HIDDEN_OK):
        add(1, "Runs from a hidden folder")
    if cpu > 90 and low not in {"firefox", "chrome", "code", "ffmpeg", "python3", "gnome-shell"}:
        add(1, f"Sustained high CPU ({cpu:.0f}%)")
    level = {0: None, 1: "low", 2: "med", 3: "high"}[score]
    return level, "; ".join(reasons)


def processes(interval: float = 0.4) -> list[dict]:
    if psutil is None:
        return []
    procs = []
    attrs = ["pid", "ppid", "name", "username", "memory_info", "exe", "cmdline", "create_time", "status", "num_threads"]
    for p in psutil.process_iter(attrs):
        procs.append(p)
        try:
            p.cpu_percent(None)
        except Exception:
            pass
    time.sleep(interval)
    listen_pids = {c.pid for c in _all_conns() if c.status == psutil.CONN_LISTEN and c.pid}
    ncpu = psutil.cpu_count() or 1
    rows = []
    for p in procs:
        try:
            i = p.info
            cpu = p.cpu_percent(None) / ncpu
            cmd = " ".join(i["cmdline"] or [])
            exe = i["exe"] or ""
            kernel = not exe and not i["cmdline"]
            level, why = (None, "") if kernel else assess(i["name"], exe, cmd, i["username"] or "", cpu, i["pid"] in listen_pids)
            rss = i["memory_info"].rss if i["memory_info"] else 0
            io_tot = 0
            try:
                io = p.io_counters()
                io_tot = io.read_bytes + io.write_bytes
            except Exception:
                pass
            rows.append({
                "pid": i["pid"], "ppid": i["ppid"], "name": i["name"] or "?",
                "user": i["username"] or "?", "cpu": cpu, "rss": rss,
                "io_bytes": io_tot, "threads": i["num_threads"] or 0,
                "state": i["status"], "uptime_sec": max(0.0, time.time() - (i["create_time"] or time.time())),
                "started": time.strftime("%H:%M:%S %d-%b", time.localtime(i["create_time"])),
                "cmd": cmd or f"[{i['name']}]", "exe": exe, "level": level, "why": why, "kernel": kernel,
            })
        except Exception:
            continue
    return rows


# ---------------------------------------------------------------------------
# Software, Crashes & Security Compatibility Wrappers
# ---------------------------------------------------------------------------
def apt_repositories() -> list[str]:
    repos = []
    for f in ["/etc/apt/sources.list"] + sorted(glob.glob("/etc/apt/sources.list.d/*.list")) + sorted(glob.glob("/etc/apt/sources.list.d/*.sources")):
        for line in read(f).splitlines():
            s = line.strip()
            if s and not s.startswith("#") and (s.startswith(("deb ", "deb-src ", "URIs:"))):
                repos.append(f"{os.path.basename(f)}: {s[:110]}")
    return repos[:60]


def crash_reports() -> list[dict]:
    out = []
    for p in sorted(glob.glob("/var/crash/*.crash")):
        try:
            st = os.stat(p)
            out.append({"file": os.path.basename(p), "time": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)), "size": fmt_bytes(st.st_size)})
        except Exception:
            pass
    return out


def packages() -> dict:
    res = {"count": 0, "largest": [], "recent": [], "upgradable": [], "snaps": [], "flatpaks": [], "repos": [], "crashes": []}
    pk = []
    for line in run(["dpkg-query", "-W", "-f=${Installed-Size}\t${Package}\t${Version}\n"], 30).splitlines():
        p = line.split("\t")
        if len(p) == 3 and p[0].isdigit():
            pk.append((int(p[0]) * 1024, p[1], p[2]))
    res["count"] = len(pk)
    res["largest"] = [[n, v, (fmt_bytes(s), s)] for s, n, v in sorted(pk, reverse=True)[:40]]
    recent = []
    for f in ("/var/log/dpkg.log", "/var/log/dpkg.log.1"):
        for line in read(f).splitlines():
            m = re.match(r"(\S+ \S+) install (\S+) \S+ (\S+)", line)
            if m:
                recent.append([m.group(1), m.group(2), m.group(3)])
    res["recent"] = recent[::-1][:40]
    for line in run(["apt", "list", "--upgradable"], 20).splitlines():
        if "[upgradable" in line:
            m = re.match(r"(\S+?)/\S+ (\S+) .*upgradable from: (\S+)", line)
            if m:
                res["upgradable"].append([m.group(1), m.group(3), m.group(2)])
    for line in run(["snap", "list"]).splitlines()[1:]:
        p = line.split()
        if len(p) >= 3:
            res["snaps"].append([p[0], p[1], "snap"])
    for line in run(["flatpak", "list", "--app", "--columns=name,version"]).splitlines():
        p = line.split("\t")
        res["flatpaks"].append([p[0], p[1] if len(p) > 1 else "", "flatpak"])
    res["repos"] = apt_repositories()
    res["crashes"] = crash_reports()
    return res


def recent_logins() -> list[str]:
    return run(["last", "-n", "12", "-w"]).splitlines()


def kernel_errors(allow_prompt: bool = False) -> list[str]:
    out = run(["journalctl", "-k", "-p", "err", "-b", "-n", "40", "--no-pager"], 8)
    if (not out or "Hint" in out[:80]) and (allow_prompt or os.geteuid() == 0):
        priv = PH.run_privileged("journal_kernel", allow_prompt=allow_prompt or os.geteuid() == 0)
        if priv.get("ok"):
            out = priv["stdout"]
    if not out:
        out = run(["dmesg", "--level=err,crit,alert,emerg"], 5)
    return [l for l in out.splitlines() if l.strip() and not l.startswith("-- ")]


def _ssh_setting(key: str, default: str) -> str:
    val = default
    for f in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        for line in read(f).splitlines():
            m = re.match(rf"^\s*{key}\s+(\S+)", line, re.I)
            if m:
                val = m.group(1).lower()
                break
    return val


_UPG_CACHE: tuple[float, int] = (0.0, 0)


def packages_upgradable_count() -> int:
    global _UPG_CACHE
    now = time.time()
    if _UPG_CACHE[0] > 0.0 and (now - _UPG_CACHE[0]) < 90.0:
        return _UPG_CACHE[1]
    out = run(["apt", "list", "--upgradable"], 10)
    cnt = len([l for l in out.splitlines() if "[upgradable" in l])
    _UPG_CACHE = (now, cnt)
    return cnt


def boot_failed_units() -> list[str]:
    out = run(["systemctl", "--failed", "--no-legend", "--no-pager", "--plain"])
    return [l.split()[0] for l in out.splitlines() if l.split()]


def security_findings(
    procs=None,
    ports=None,
    auto=None,
    allow_prompt: bool = False,
    upgradable_count: int | None = None,
    failed_units: list[str] | None = None,
    kernel_errs: list[str] | None = None,
) -> list[dict]:
    """Delegate to Section 17 security_audit engine while preserving legacy return type."""
    import security_audit as SA

    res = SA.run_security_audit(
        procs=procs,
        ports=ports,
        auto=auto,
        allow_prompt=allow_prompt,
        upgradable_count=upgradable_count,
        failed_units=failed_units,
        kernel_errs=kernel_errs,
    )
    return res["findings"]


def health_score(findings: list[dict]) -> int:
    """Backward-compatible wrapper returning integer score."""
    pen = {"CRITICAL": 22, "HIGH": 14, "MEDIUM": 6, "LOW": 2, "high": 14, "med": 6, "low": 2}
    return max(0, 100 - sum(pen.get(f.get("severity", ""), 0) for f in findings))
