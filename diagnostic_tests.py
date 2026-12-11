# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Extensible Hardware Diagnostic Test Library v0.2.0 (Section 22).

Classifies and executes diagnostic tests across all hardware subsystems using 8 test tiers:
  1. Passive inspection
  2. Live monitoring
  3. Read-only health queries
  4. Non-destructive functional tests
  5. Performance benchmarks
  6. Controlled stress tests (confirmation required)
  7. Manual physical inspection
  8. Unsupported / unavailable tests
"""
from __future__ import annotations

import os
import shutil

import architecture as A
import benchmarks as B
import collectors as C


TEST_REGISTRY: list[dict] = [
    {"id": "cpu_ident", "component": "CPU", "category": "1. Passive inspection", "name": "CPU Identification, Microcode & ISA Flags", "auto_runnable": True},
    {"id": "cpu_vuln", "component": "CPU", "category": "3. Read-only health queries", "name": "CPU Speculative Vulnerability & Mitigation Audit", "auto_runnable": True},
    {"id": "cpu_throt", "component": "CPU", "category": "2. Live monitoring", "name": "CPU Frequency, Power & Thermal Throttling Check", "auto_runnable": True},
    {"id": "cpu_bench", "component": "CPU", "category": "5. Performance benchmarks", "name": "CPU Single-Core & Multi-Core Throughput", "auto_runnable": True},
    {"id": "cpu_stress", "component": "CPU", "category": "6. Controlled stress tests", "name": "Thermally-Guarded CPU Stress Test (Confirmation Required)", "auto_runnable": False},

    {"id": "ram_dimm", "component": "RAM", "category": "3. Read-only health queries", "name": "Physical DIMM Slots, Rated Speed & EDAC ECC Check", "auto_runnable": True},
    {"id": "ram_bw", "component": "RAM", "category": "5. Performance benchmarks", "name": "RAM Sequential & Copy Bandwidth", "auto_runnable": True},
    {"id": "ram_pattern", "component": "RAM", "category": "4. Non-destructive functional tests", "name": "Bounded Userspace Memory Bit-Pattern Verification", "auto_runnable": False},

    {"id": "gpu_sleep", "component": "GPU / dGPU", "category": "2. Live monitoring", "name": "Sleep-Safe Integrated & Discrete GPU Power/Clock Probe", "auto_runnable": True},
    {"id": "gpu_api", "component": "GPU / dGPU", "category": "4. Non-destructive functional tests", "name": "OpenGL & Vulkan Driver Capability Probe", "auto_runnable": True},

    {"id": "sto_smart", "component": "Storage", "category": "3. Read-only health queries", "name": "SMART / NVMe Wear, Temp & Error Log Query", "auto_runnable": True},
    {"id": "sto_fs", "component": "Storage", "category": "4. Non-destructive functional tests", "name": "Filesystem Free Space, Inodes, RAID/LVM & tmpfs Check", "auto_runnable": True},
    {"id": "sto_bench", "component": "Storage", "category": "5. Performance benchmarks", "name": "Physical Mount Sequential Read/Write Benchmark", "auto_runnable": True},

    {"id": "cool_resp", "component": "Cooling", "category": "2. Live monitoring", "name": "Thermal Zones, Trip Points, Fan RPM & Cooling Curve", "auto_runnable": True},
    {"id": "cool_phys", "component": "Cooling", "category": "7. Manual physical inspection", "name": "Thermal Paste / Heatsink Contact / Fan Dust Checklist", "auto_runnable": True},

    {"id": "net_conn", "component": "Network", "category": "4. Non-destructive functional tests", "name": "Gateway Ping, Jitter, DNS & Internet Reachability Test", "auto_runnable": True},

    {"id": "disp_edid", "component": "Display", "category": "1. Passive inspection", "name": "EDID Panel Identity, Resolution, BPC & Refresh Check", "auto_runnable": True},
    {"id": "disp_pix", "component": "Display", "category": "7. Manual physical inspection", "name": "Visual Pixel, Gradient & Backlight Uniformity Inspection", "auto_runnable": False},

    {"id": "mb_smbios", "component": "Motherboard", "category": "3. Read-only health queries", "name": "SMBIOS/DMI, TPM, Voltage Rails & PCIe Link Audit", "auto_runnable": True},
    {"id": "mb_phys", "component": "Motherboard", "category": "8. Unsupported / unavailable tests", "name": "Physical Capacitors, PCB Traces & VRM Resistance (Hardware Probe Required)", "auto_runnable": False},

    {"id": "periph_enum", "component": "Peripherals", "category": "1. Passive inspection", "name": "USB, Audio, Camera, Bluetooth, Printer & HID Battery Audit", "auto_runnable": True},
]


def list_tests() -> list[dict]:
    """Return full diagnostic test catalog with real-time availability annotations."""
    out = []
    has_root_smart = os.geteuid() == 0
    for t in TEST_REGISTRY:
        item = dict(t)
        avail = "Ready"
        if t["id"] == "ram_dimm" and not has_root_smart:
            avail = "Partial (unlock root for full DMI)"
        elif t["id"] == "sto_smart" and not shutil.which("smartctl"):
            avail = "Unavailable (install smartmontools)"
        elif t["id"] in ("cpu_stress", "ram_pattern", "disp_pix"):
            avail = "Interactive / Requires Confirmation"
        elif "8." in t["category"]:
            avail = "Unsupported in Software"
        item["availability"] = avail
        out.append(item)
    return out


def run_test(test_id: str, allow_prompt: bool = False) -> dict:
    """Execute a registered diagnostic test safely and return structured evidence."""
    meta = next((t for t in TEST_REGISTRY if t["id"] == test_id), None)
    if not meta:
        return {"id": test_id, "status": "UNKNOWN", "result": "Unknown test ID", "evidence": "", "limitation": ""}

    def _ret(status: str, result: str, evidence: str, limitation: str = "") -> dict:
        return {**meta, "status": status, "result": result, "evidence": evidence, "limitation": limitation}

    if test_id == "cpu_ident":
        m = A.cpu_microarchitecture()
        return _ret("GOOD", f"{m['model_name']} · Microcode {m['microcode']}",
                    f"{m['physical_cores']}C/{m['logical_processors']}T · {m['microarchitecture']} · {m['hybrid_topology']}",
                    m["source_note"])

    if test_id == "cpu_vuln":
        vs = C.cpu_vulnerabilities()
        if not vs:
            return _ret("UNKNOWN", "Vulnerability sysfs entries not exposed", "/sys/devices/system/cpu/vulnerabilities absent")
        bad = [v["name"] for v in vs if v["vulnerable"]]
        return _ret("WARNING" if bad else "GOOD",
                    f"{len(vs)} checks · {len(bad)} vulnerable" if bad else f"All {len(vs)} mitigations active/unaffected",
                    ", ".join(f"{v['name']}: {v['status'][:45]}" for v in vs[:4]))

    if test_id == "cpu_throt":
        th = C.thermal_throttle_status()
        cnt = th["package_throttle_count"] + th["core_throttle_count"]
        pw = C.cpu_power_watts()
        return _ret("WARNING" if cnt > 0 else "GOOD",
                    f"Throttle events={cnt}, Power-limit={th['power_limit_count']}",
                    f"RAPL package power={pw} W" if pw is not None else "RAPL energy_uj unavailable without root")

    if test_id == "cpu_bench":
        r1 = B.bench_cpu_single()
        r2 = B.bench_cpu_multi()
        return _ret("GOOD", f"Single={r1['score']} pts · Multi={r2['score']} pts",
                    f"Peak temp={r2.get('peak_temp_c')}°C · Clock={r2.get('clock_mhz')} MHz", r1["limitations"])

    if test_id == "ram_dimm":
        ram = C.ram_modules(allow_prompt=allow_prompt)
        ed = ram.get("edac", {})
        if not ram["available"]:
            return _ret("UNKNOWN", "DMI DIMM details require root authorization", f"EDAC supported={ed.get('supported')}", ram["reason"])
        pop = [s for s in ram["slots"] if s["populated"]]
        return _ret("GOOD", f"{len(pop)} DIMM(s) populated · {ram['channels_hint']} · ECC={ram['ecc']}",
                    ", ".join(f"{s['locator']}:{s['size']}@{s['speed']}" for s in pop[:4]))

    if test_id == "ram_bw":
        rw = B.bench_ram_read_write()
        return _ret("GOOD", f"{rw['score']} {rw['unit']}", rw["methodology"], rw["limitations"])

    if test_id == "gpu_sleep":
        gs = C.gpu_live(wake_sleeping=False)
        if not gs:
            return _ret("UNKNOWN", "No live DRM GPU telemetry exposed", "Check gpu_static PCI listing")
        return _ret("GOOD", "; ".join(f"{g['name']}={g['power_state']}" for g in gs),
                    " | ".join(g["note"] for g in gs), "Sleeping discrete GPUs were not woken.")

    if test_id == "gpu_api":
        caps = C.gpu_capabilities()
        gl, vk = caps["opengl"], caps["vulkan"]
        return _ret("GOOD" if (gl["available"] or vk["available"]) else "UNKNOWN",
                    f"OpenGL={'Yes' if gl['available'] else 'No'} · Vulkan={'Yes' if vk['available'] else 'No'}",
                    f"GL={gl['renderer']} · VK devices={len(vk['devices'])}")

    if test_id == "sto_smart":
        sm = C.smart_details(allow_prompt=allow_prompt)
        verified = [s for s in sm if s["smart_passed"] is not None]
        if not verified:
            return _ret("UNKNOWN", f"{len(sm)} drive(s) detected; SMART requires root", "Run Unlock Privileged Diagnostics")
        failed = [s["disk"] for s in verified if not s["smart_passed"]]
        return _ret("CRITICAL" if failed else "GOOD",
                    f"FAILED: {failed}" if failed else f"{len(verified)}/{len(sm)} drive(s) SMART PASSED",
                    ", ".join(f"{s['disk']}:{s['temp_c']}°C/wear={s['wear_pct']}%" for s in verified))

    if test_id == "sto_fs":
        d = C.disks()
        rl = C.storage_raid_lvm()
        tmp_fs = C.mount_fstype_for_path("/tmp")
        return _ret("GOOD", f"{len(d)} mounts · /tmp fstype={tmp_fs} · RAID={len(rl['raid'])} · LVM={len(rl['lvm'])}",
                    ", ".join(f"{x['mount']}={x['percent']:.0f}%(inodes {x['inode_pct']}%)" for x in d[:4]))

    if test_id == "sto_bench":
        st = B.bench_storage_seq()
        return _ret("GOOD" if st["available"] else "UNKNOWN", f"{st['score']} {st['unit']} ({st['validity']})",
                    st["methodology"], st["limitations"])

    if test_id == "cool_resp":
        mb = C.motherboard_telemetry()
        temps, fans = C.sensors()
        return _ret("GOOD" if temps else "UNKNOWN",
                    f"{len(temps)} temp sensor(s), {len(fans)} fan(s), {len(mb['thermal_zones'])} thermal zone(s)",
                    ", ".join(f"{z['type']}={z['temp_c']}°C" for z in mb["thermal_zones"][:4]))

    if test_id == "cool_phys":
        return _ret("INFORMATIONAL", "Manual physical inspection required for TIM/paste & dust",
                    "Software cannot see dried thermal paste or heatsink dust directly.",
                    "Inspect vents, fan spin, and mounting pressure safely with power disconnected.")

    if test_id == "net_conn":
        lat = C.net_latency_probe()
        conn = C.net_connectivity_probe()
        if conn.get("disabled"):
            ok = lat["latency_ms"] is not None
            return _ret("GOOD" if ok else "WARNING", f"GW={lat['latency_ms']}ms · internet checks are off (privacy default)",
                        f"Gateway={lat['gateway']}, loss={lat['loss_pct']}%, jitter={lat.get('jitter_ms')}ms",
                        "Enable 'Allow internet checks' in Settings to also test DNS and internet reachability.")
        ok = lat["latency_ms"] is not None and conn["dns_ok"]
        return _ret("GOOD" if ok else "WARNING",
                    f"GW={lat['latency_ms']}ms · DNS={conn['dns_ms']}ms · Inet={conn['internet_ping_ms']}ms",
                    f"Gateway={lat['gateway']}, loss={lat['loss_pct']}%, jitter={lat.get('jitter_ms')}ms")

    if test_id == "disp_edid":
        ds = C.displays()
        if not ds:
            return _ret("UNKNOWN", "No active display connectors reported", "Headless or compositor restricted")
        return _ret("GOOD", f"{len(ds)} active display(s): {ds[0]['model']} {ds[0]['resolution']}",
                    f"Refresh={ds[0]['refresh_hz']}Hz, BPC={ds[0]['bpc']}, Size={ds[0]['physical_size']}",
                    ds[0]["note"])

    if test_id == "mb_smbios":
        mb = C.motherboard_telemetry()
        pcie = A.pcie_topology()
        return _ret("GOOD", f"TPM={mb['tpm']['version']} · {len(mb['voltages'])} voltage rail(s) · {len(pcie)} PCIe nodes",
                    f"Board={C.read('/sys/class/dmi/id/board_name', 'n/a')}, BIOS={C.read('/sys/class/dmi/id/bios_version', 'n/a')}",
                    mb["limitation_note"])

    if test_id == "periph_enum":
        inv = C.peripherals_inventory()
        return _ret("GOOD", f"{len(inv)} connected/configured peripherals detected",
                    ", ".join(f"{x['kind']}:{x['name'][:22]}" for x in inv[:5]))

    return _ret("UNSUPPORTED", "Interactive or physical test cannot be automated silently", meta["category"],
                "Launch interactively from GUI or perform physical inspection.")
