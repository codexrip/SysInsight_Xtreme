# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Explainable Individual Component Health & Overall PC Performance Engine v0.2.0 (Sections 12, 20, 21).

Evaluates all 16 system components individually:
  1. CPU                   9. Network
  2. GPU (Integrated)     10. Display
  3. Discrete GPU         11. Peripherals
  4. RAM                  12. PCI/PCIe & Buses
  5. Storage              13. Operating System
  6. Battery              14. Software Environment
  7. Cooling              15. Security
  8. Motherboard          16. Power & Thermal Systems

Strictly separates Overall PC Health (wear, thermals, SMART, errors, security)
from Overall PC Performance (headroom, I/O latency, thermal ceiling, benchmarks).
Explicitly distinguishes directly measured vs indirect vs physical-inspection-only limits.
Normalizes effective weights across available components — never gives UNKNOWN = 100%.
"""
from __future__ import annotations

import re

import os
import time
from concurrent.futures import ThreadPoolExecutor

import architecture as A
import collectors as C
import security_audit as SA
import tracker as T

try:
    import psutil
except ImportError:
    psutil = None


_JOURNAL_PREFIX = re.compile(r"^\S+\s+\d+\s+[\d:]+\s+\S+\s+kernel:\s*")


def _distinct_kernel_errors(kerr) -> list[str]:
    """Group kernel error lines by message with timestamps/numbers removed."""
    seen: dict[str, str] = {}
    for line in kerr or []:
        key = re.sub(r"\d+", "#", _JOURNAL_PREFIX.sub("", str(line)))[:120]
        seen.setdefault(key, line)
    return list(seen.values())


def score_to_status(score: float | None) -> str:
    if score is None:
        return "UNKNOWN"
    if score >= 90:
        return "EXCELLENT"
    if score >= 75:
        return "GOOD"
    if score >= 60:
        return "FAIR"
    if score >= 45:
        return "WARNING"
    if score >= 25:
        return "POOR"
    return "CRITICAL"


BASE_WEIGHTS = {
    "CPU": 0.11,
    "GPU": 0.06,
    "Discrete GPU": 0.05,
    "RAM": 0.09,
    "Storage": 0.12,
    "Battery": 0.08,
    "Cooling": 0.09,
    "Motherboard": 0.05,
    "Network": 0.06,
    "Display": 0.03,
    "Peripherals": 0.03,
    "PCI/PCIe & Buses": 0.04,
    "Operating System": 0.06,
    "Software Environment": 0.04,
    "Security": 0.05,
    "Power & Thermal Systems": 0.04,
}


def _make_check(
    metric: str,
    value: str,
    acceptable_range: str,
    rule: str,
    max_pts: float,
    deducted: float,
    reason: str,
    evidence: str,
    status: str,
    measurement_type: str = "Measured",
) -> dict:
    awarded = max(0.0, round(max_pts - deducted, 1))
    return {
        "metric": metric,
        "value": value,
        "acceptable_range": acceptable_range,
        "rule": rule,
        "points_awarded": awarded,
        "points_deducted": round(deducted, 1),
        "deduction_reason": reason,
        "evidence": evidence,
        "status": status,
        "measurement_type": measurement_type,
    }


def _assess_cooling_physical(pkg_temp: float | None, cpu_load: float, throt_cnt: int, fans: list[dict], h24_stats: dict) -> dict:
    """Analyze indirect indicators of cooling / thermal paste degradation honestly (Section 12)."""
    peak_24h = h24_stats.get("max_temp_c", {}).get("max")
    avg_24h = h24_stats.get("max_temp_c", {}).get("avg")
    stalled_fans = [f for f in fans if f.get("rpm", 1) == 0 and (pkg_temp or 0) > 65]

    if stalled_fans:
        return {
            "condition": "Critical Cooling Anomaly (Suspected Fan Failure/Obstruction)",
            "explanation": f"Fan '{stalled_fans[0]['label']}' reports 0 RPM while system is above 65°C.",
            "manual_checklist": [
                "Verify fan spins freely without dust blockage or cable obstruction.",
                "Inspect fan connector/motor before running heavy workloads.",
                "Observe manufacturer warranty/ESD safety before opening chassis.",
            ],
        }

    # High temp at low utilization or repeated throttling suggests thermal transfer / airflow degradation
    low_load_hot = (pkg_temp is not None and pkg_temp >= 76 and cpu_load < 25)
    if throt_cnt > 0 or low_load_hot or (peak_24h is not None and peak_24h >= 90):
        return {
            "condition": "Suspected Cooling Degradation (Indirect Indicators)",
            "explanation": (
                "Cooling performance suggests a possible thermal-transfer or airflow problem "
                f"(current={pkg_temp}°C at {cpu_load:.0f}% load, 24h peak={peak_24h}°C, throttle events={throt_cnt}). "
                "Software cannot directly inspect dried thermal paste, heatsink contact pressure, or dust buildup."
            ),
            "manual_checklist": [
                "Inspect exhaust vents and fan blades for dust buildup.",
                "Verify laptop intakes are unobstructed on a hard flat surface.",
                "If safe and outside warranty restrictions, physically inspect heatsink contact and thermal interface material (paste/pads).",
            ],
        }

    return {
        "condition": "Thermal Envelope Nominal",
        "explanation": (
            f"Temperatures and fan telemetry are within healthy limits (24h avg={avg_24h}°C). "
            "Note: physical paste dryness or light dust cannot be measured directly without visual inspection."
        ),
        "manual_checklist": [
            "Periodic visual dust inspection of vents every 6–12 months.",
        ],
    }


_LAST_EVAL: tuple[float, dict | None] = (0.0, None)


def _collect_future(fut, default, timeout: float = 18.0):
    try:
        return fut.result(timeout=timeout)
    except Exception:
        return default


def evaluate_all(allow_prompt: bool = False, force: bool = False) -> dict:
    global _LAST_EVAL
    now = time.time()
    if not force and not allow_prompt and _LAST_EVAL[1] is not None and (now - _LAST_EVAL[0]) < 12.0:
        return _LAST_EVAL[1]

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_sensors = pool.submit(C.sensors)
        f_bats = pool.submit(C.battery)
        f_gpus = pool.submit(C.gpu_live, False)
        f_gpus_static = pool.submit(C.gpu_static)
        f_disks = pool.submit(C.disks)
        f_smart = pool.submit(C.smart_details, allow_prompt)
        f_ports = pool.submit(C.listening)
        f_procs = pool.submit(C.processes, 0.12)
        f_throt = pool.submit(C.thermal_throttle_status)
        f_kerr = pool.submit(C.kernel_errors, allow_prompt)
        f_failed = pool.submit(C.boot_failed_units)
        f_periph_b = pool.submit(C.peripheral_batteries)
        f_periph_i = pool.submit(C.peripherals_inventory)
        f_disp = pool.submit(C.displays)
        f_pcie = pool.submit(A.pcie_topology)
        f_lat = pool.submit(C.net_latency_probe)
        f_psi = pool.submit(C.memory_pressure_psi)
        f_edac = pool.submit(C.edac_memory_status)
        f_mb = pool.submit(C.motherboard_telemetry)
        f_upg = pool.submit(C.packages_upgradable_count)
        f_h24 = pool.submit(T.query_telemetry_window, 24.0)

        temps, fans = _collect_future(f_sensors, ([], []))
        bats = _collect_future(f_bats, [])
        gpus = _collect_future(f_gpus, [])
        gpus_static = _collect_future(f_gpus_static, [])
        disks = _collect_future(f_disks, [])
        smart = _collect_future(f_smart, [])
        ports = _collect_future(f_ports, [])
        procs = _collect_future(f_procs, [])
        throt = _collect_future(f_throt, {"package_throttle_count": 0, "core_throttle_count": 0, "power_limit_count": 0})
        kerr = _collect_future(f_kerr, [])
        failed_units = _collect_future(f_failed, [])
        peripherals = _collect_future(f_periph_b, [])
        periph_inv = _collect_future(f_periph_i, [])
        disp = _collect_future(f_disp, [])
        pcie = _collect_future(f_pcie, [])
        lat = _collect_future(f_lat, {"gateway": "", "latency_ms": None, "loss_pct": None})
        psi = _collect_future(f_psi, {})
        edac = _collect_future(f_edac, {"supported": False, "ce_total": 0, "ue_total": 0})
        mb_tel = _collect_future(f_mb, {"voltages": [], "board_temps": [], "thermal_zones": [], "limitation_note": ""})
        upg = _collect_future(f_upg, 0)
        h24 = _collect_future(f_h24, {"stats": {}})

    try:
        sec_res = SA.run_security_audit(
            procs=procs, ports=ports, allow_prompt=allow_prompt,
            upgradable_count=upg, failed_units=failed_units, kernel_errs=kerr,
        )
    except Exception as e:
        sec_res = {
            "findings": [{"severity": "UNKNOWN", "title": f"Security audit error: {e}", "action": "Open Security page"}],
            "firewall": {"any_active": False, "summary": "Unavailable", "stacks": []},
        }
    sec_findings = sec_res.get("findings", [])

    try:
        cpu_load = psutil.cpu_percent(interval=0.1) if psutil else 0.0
        vm = psutil.virtual_memory() if psutil else None
        sw = psutil.swap_memory() if psutil else None
    except Exception:
        cpu_load, vm, sw = 0.0, None, None
    load1 = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
    ncpu = os.cpu_count() or 1

    components: dict[str, dict] = {}
    all_findings: list[dict] = []

    def add_comp(
        name: str,
        checks: list[dict],
        missing: list[str],
        confidence: str,
        recs: list[str],
        target_page: str,
        physical_notes: str = "",
    ) -> None:
        if not checks:
            components[name] = {
                "name": name,
                "score": None,
                "status": "UNKNOWN",
                "base_weight": BASE_WEIGHTS[name],
                "effective_weight": 0.0,
                "confidence": "Insufficient data",
                "missing": missing,
                "checks": [],
                "total_deducted": 0.0,
                "recommendations": recs,
                "target_page": target_page,
                "physical_notes": physical_notes,
            }
            return
        total_max = sum(c["points_awarded"] + c["points_deducted"] for c in checks)
        total_awarded = sum(c["points_awarded"] for c in checks)
        score = round((total_awarded / max(total_max, 1.0)) * 100.0, 1)
        deducted = round(sum(c["points_deducted"] for c in checks), 1)
        components[name] = {
            "name": name,
            "score": score,
            "status": score_to_status(score),
            "base_weight": BASE_WEIGHTS[name],
            "effective_weight": 0.0,
            "confidence": confidence,
            "missing": missing,
            "checks": checks,
            "total_deducted": deducted,
            "recommendations": recs,
            "target_page": target_page,
            "physical_notes": physical_notes,
        }

    # 1. CPU
    pkg_temp = None
    t_cnt = 0
    try:
        cpu_temps = [t for t in temps if any(k in (t["chip"] + t["label"]).lower() for k in ("core", "pkg", "cpu", "tctl", "tdie"))]
        pkg_temp = max((t["current"] for t in cpu_temps), default=None)
        cpu_checks, cpu_missing, cpu_recs = [], [], []
        if pkg_temp is not None:
            ded = 0.0 if pkg_temp < 75 else (10.0 if pkg_temp < 85 else (25.0 if pkg_temp < 95 else 45.0))
            st = "GOOD" if ded == 0 else ("WARNING" if ded <= 10 else ("POOR" if ded <= 25 else "CRITICAL"))
            cpu_checks.append(_make_check(
                "CPU Package / Core Temp", f"{pkg_temp:.1f} °C", "< 75 °C nominal; < 85 °C under load",
                "0 deduct <75°C, -10 (75–84°C), -25 (85–94°C), -45 (>=95°C)", 50.0, ded,
                "Within safe thermal envelope" if ded == 0 else f"Elevated CPU temperature ({pkg_temp:.1f}°C)",
                f"{len(cpu_temps)} CPU temperature sensor(s)", st,
            ))
            if ded >= 10:
                cpu_recs.append("Inspect cooling vents/fans if high CPU temperatures persist at moderate load.")
        else:
            cpu_missing.append("CPU temperature sensors not exposed")

        t_cnt = throt.get("package_throttle_count", 0) + throt.get("core_throttle_count", 0)
        th_ded = 0.0 if t_cnt == 0 else (15.0 if t_cnt < 10 else 30.0)
        cpu_checks.append(_make_check(
            "Thermal Throttling Counters", f"{t_cnt} event(s)", "0 hardware throttle events",
            "0 deduct if 0 events, -15 (<10 events), -30 (>=10 events)", 30.0, th_ded,
            "No thermal throttling detected" if th_ded == 0 else f"CPU throttled {t_cnt} time(s) since boot",
            "/sys/devices/system/cpu/cpu*/thermal_throttle/*", "GOOD" if th_ded == 0 else "WARNING",
        ))
        if th_ded > 0:
            all_findings.append({
                "severity": "HIGH", "component": "CPU", "title": f"CPU thermal throttling recorded ({t_cnt} events)",
                "evidence": f"package={throt.get('package_throttle_count', 0)}, core={throt.get('core_throttle_count', 0)}",
                "impact": f"-{th_ded} pts on CPU Health", "action": "Check fan curve, vents, and cooling contact.",
            })
        cpu_checks.append(_make_check(
            "CPU Utilization (Informational)", f"{cpu_load:.1f}%", "Workload-dependent (high load is not a hardware fault)",
            "0 deductions for legitimate workload activity", 20.0, 0.0,
            "Healthy computation" if cpu_load < 85 else "Sustained heavy workload (informational, not unhealthy)",
            f"Load avg {load1:.2f} across {ncpu} logical CPUs", "EXCELLENT" if cpu_load < 70 else "GOOD",
        ))
        add_comp("CPU", cpu_checks, cpu_missing, "High" if pkg_temp is not None else "Moderate", cpu_recs, "Hardware Architecture")
    except Exception as e:
        add_comp("CPU", [], [f"CPU evaluation error: {e}"], "Insufficient data", [], "Hardware Architecture")

    # 2. Integrated / Primary GPU
    try:
        igpus = [g for g in gpus if not g.get("is_discrete")]
        igpu_static = [g for g in gpus_static if not g.get("IsDiscrete")]
        gpu_checks, gpu_missing = [], []
        if igpus:
            g = igpus[0]
            if g.get("temp") is not None:
                gt = g["temp"]
                ded = 0.0 if gt < 80 else (15.0 if gt < 90 else 35.0)
                gpu_checks.append(_make_check(
                    f"{g['name']} Temperature", f"{gt:.1f} °C", "< 80 °C nominal",
                    "0 deduct <80°C, -15 (80–89°C), -35 (>=90°C)", 50.0, ded,
                    "Normal GPU temperature" if ded == 0 else f"GPU warm ({gt:.1f}°C)",
                    f"Driver {g['driver']}", "GOOD" if ded == 0 else "WARNING",
                ))
            gpu_checks.append(_make_check(
                "Primary GPU Driver Binding", g.get("driver", "unknown"), "Active DRM kernel driver",
                "0 deduct if bound", 50.0, 0.0 if g.get("driver") else 25.0,
                "DRM graphics driver bound cleanly", g.get("slot", ""), "GOOD",
            ))
        elif igpu_static:
            g0 = igpu_static[0]
            gpu_checks.append(_make_check(
                "Primary GPU Driver", g0.get("Driver", "unknown"), "Active kernel driver bound",
                "0 deduct if bound", 100.0, 0.0 if g0.get("Driver") != "unbound" else 30.0,
                "Kernel graphics driver bound" if g0.get("Driver") != "unbound" else "GPU unbound", g0.get("Device", ""), "GOOD",
            ))
        else:
            gpu_missing.append("No primary/integrated GPU exposed")
        add_comp("GPU", gpu_checks, gpu_missing, "Moderate" if gpu_checks else "Insufficient data", [], "Hardware")
    except Exception as e:
        add_comp("GPU", [], [f"GPU evaluation error: {e}"], "Insufficient data", [], "Hardware")

    # 3. Discrete GPU (sleep-safe)
    try:
        dgpus = [g for g in gpus if g.get("is_discrete")]
        dgpu_static = [g for g in gpus_static if g.get("IsDiscrete")]
        dg_checks, dg_missing = [], []
        if dgpus:
            dg = dgpus[0]
            if dg.get("power_state") == "suspended":
                dg_checks.append(_make_check(
                    f"{dg['name']} Runtime PM", "Suspended (D3cold)", "Asleep when idle preserves battery/thermals",
                    "0 deductions; dGPU sleep state preserved without waking", 100.0, 0.0,
                    "Discrete GPU cleanly power-gated", dg.get("note", ""), "GOOD",
                ))
            else:
                if dg.get("temp") is not None:
                    dt = dg["temp"]
                    ded = 0.0 if dt < 82 else (15.0 if dt < 92 else 35.0)
                    dg_checks.append(_make_check(
                        f"{dg['name']} Temp", f"{dt:.1f} °C", "< 82 °C under load",
                        "0 deduct <82°C, -15 (82–91°C), -35 (>=92°C)", 60.0, ded,
                        "Normal dGPU temp" if ded == 0 else f"Hot discrete GPU ({dt:.1f}°C)",
                        f"Driver {dg.get('driver')}", "GOOD" if ded == 0 else "WARNING",
                    ))
                dg_checks.append(_make_check(
                    f"{dg['name']} Driver Binding", dg.get("driver", "unknown"), "Active kernel driver",
                    "0 deduct if bound", 40.0, 0.0 if dg.get("driver") else 25.0,
                    "Discrete GPU driver operational", dg.get("slot", ""), "GOOD",
                ))
        elif dgpu_static:
            g0 = dgpu_static[0]
            dg_checks.append(_make_check(
                "Discrete GPU PCI Driver", g0.get("Driver", "unbound"), "Kernel driver bound",
                "0 deduct if bound, -30 if unbound", 100.0, 0.0 if g0.get("Driver") != "unbound" else 30.0,
                f"State={g0.get('PowerState')}", g0.get("Device", ""), "GOOD" if g0.get("Driver") != "unbound" else "WARNING",
            ))
        else:
            dg_missing.append("No discrete secondary GPU installed (integrated-only system)")
        add_comp("Discrete GPU", dg_checks, dg_missing, "Moderate" if dg_checks else "Insufficient data", [], "Hardware Architecture")
    except Exception as e:
        add_comp("Discrete GPU", [], [f"Discrete GPU evaluation error: {e}"], "Insufficient data", [], "Hardware Architecture")

    # 4. RAM
    try:
        ram_checks, ram_missing, ram_recs = [], [], []
        if vm is not None:
            m_ded = 0.0 if vm.percent < 85 else (10.0 if vm.percent < 94 else 25.0)
            ram_checks.append(_make_check(
                "Physical Memory Headroom", f"{vm.percent:.1f}% used", "< 85% sustained usage",
                "0 deduct <85%, -10 (85–93%), -25 (>=94%)", 50.0, m_ded,
                "Adequate free memory" if m_ded == 0 else "High RAM pressure",
                f"{C.fmt_bytes(vm.available)} available of {C.fmt_bytes(vm.total)}", "GOOD" if m_ded == 0 else "WARNING",
            ))
            if sw and sw.total > 0:
                s_ded = 0.0 if sw.percent < 40 else (10.0 if sw.percent < 75 else 20.0)
                ram_checks.append(_make_check(
                    "Swap Thrash Indicator", f"{sw.percent:.1f}% used", "< 40% swap usage",
                    "0 deduct <40%, -10 (40–74%), -20 (>=75%)", 30.0, s_ded,
                    "Minimal swap usage" if s_ded == 0 else "Heavy swap paging detected",
                    f"{C.fmt_bytes(sw.used)} / {C.fmt_bytes(sw.total)}", "GOOD" if s_ded == 0 else "WARNING",
                ))
                if s_ded >= 10:
                    ram_recs.append("Close high-memory workloads or expand physical RAM to avoid swap thrashing.")
            if edac.get("supported"):
                ue_ded = 25.0 if edac["ue_total"] > 0 else (5.0 if edac["ce_total"] > 10 else 0.0)
                ram_checks.append(_make_check(
                    "EDAC ECC Errors", f"CE={edac['ce_total']}, UE={edac['ue_total']}", "0 uncorrectable ECC errors",
                    "-25 if uncorrectable >0, -5 if correctable >10", 20.0, ue_ded,
                    "ECC memory error-free" if ue_ded == 0 else "ECC errors logged by memory controller",
                    "sysfs /sys/devices/system/edac", "GOOD" if ue_ded == 0 else "CRITICAL",
                ))
            if psi and "some" in psi and psi["some"].get("avg10", 0.0) > 5.0:
                ram_recs.append(f"Kernel memory PSI stall avg10={psi['some']['avg10']:.1f}%.")
        else:
            ram_missing.append("psutil memory counters unavailable")
        add_comp("RAM", ram_checks, ram_missing, "High" if vm else "Insufficient data", ram_recs, "Hardware Architecture",
                 "Software cannot replace offline physical bit-level burn-in tests (Memtest86+) for intermittent DIMM faults.")
    except Exception as e:
        add_comp("RAM", [], [f"RAM evaluation error: {e}"], "Insufficient data", [], "Hardware Architecture")

    # 5. Storage
    try:
        st_checks, st_missing, st_recs = [], [], []
        max_disk_pct = max((d["percent"] for d in disks), default=None)
        if max_disk_pct is not None:
            d_ded = 0.0 if max_disk_pct < 80 else (12.0 if max_disk_pct < 90 else 30.0)
            st_checks.append(_make_check(
                "Partition Free Space", f"{max_disk_pct:.0f}% max fill", "< 80% used across mounted partitions",
                "0 deduct <80%, -12 (80–89%), -30 (>=90%)", 40.0, d_ded,
                "Adequate disk space" if d_ded == 0 else f"Partition nearly full ({max_disk_pct:.0f}%)",
                f"{len(disks)} partition(s) scanned", "GOOD" if d_ded == 0 else ("WARNING" if d_ded <= 12 else "CRITICAL"),
            ))
            if d_ded > 0:
                st_recs.append("Free disk space (check Storage -> Biggest folders).")

        smart_verified = False
        for sm in smart:
            if sm.get("smart_passed") is not None:
                smart_verified = True
                passed = bool(sm["smart_passed"])
                realloc = sm.get("reallocated") or 0
                pend = sm.get("pending_sectors") or 0
                wear = sm.get("wear_pct")
                sm_ded = 0.0 if passed else 55.0
                if realloc > 0 or pend > 0:
                    sm_ded += min(25.0, (realloc + pend) * 2.0)
                if wear is not None and wear > 80:
                    sm_ded += 15.0
                st_checks.append(_make_check(
                    f"SMART Health ({sm['disk']})", "PASSED" if passed else "FAILED",
                    "SMART PASSED, 0 reallocated/pending, <80% SSD wear",
                    "-55 if SMART FAILED, -2/bad sector, -15 if wear >80%", 60.0, min(60.0, sm_ded),
                    "Drive SMART nominal" if sm_ded == 0 else f"SMART warning on {sm['disk']}",
                    f"{sm['model']} ({sm['size']})", "GOOD" if sm_ded == 0 else "CRITICAL",
                ))
                if sm_ded > 0:
                    all_findings.append({
                        "severity": "CRITICAL" if not passed else "HIGH", "component": "Storage",
                        "title": f"Drive SMART concern on /dev/{sm['disk']}",
                        "evidence": f"passed={passed}, reallocated={realloc}, pending={pend}, wear_pct={wear}",
                        "impact": f"-{min(60.0, sm_ded):.0f} pts on Storage Health",
                        "action": "Back up critical files immediately and run `smartctl -t long`.",
                    })
            elif sm.get("temp_c") is not None:
                dt = sm["temp_c"]
                tded = 0.0 if dt < 55 else (10.0 if dt < 70 else 25.0)
                st_checks.append(_make_check(
                    f"Drive Temp ({sm['disk']})", f"{dt:.1f} °C", "< 55 °C",
                    "0 deduct <55°C, -10 (55–69°C), -25 (>=70°C)", 30.0, tded,
                    "Drive temp normal" if tded == 0 else f"Hot drive ({dt:.1f}°C)", sm.get("model", ""), "GOOD" if tded == 0 else "WARNING",
                ))
        if not smart_verified:
            st_missing.append("Full SMART attribute tables require root privileges or smartmontools")
        add_comp("Storage", st_checks, st_missing, "High" if smart_verified else "Moderate", st_recs, "Storage")
    except Exception as e:
        add_comp("Storage", [], [f"Storage evaluation error: {e}"], "Insufficient data", [], "Storage")

    # 6. Battery (all batteries!)
    try:
        bat_checks, bat_missing, bat_recs = [], [], []
        if bats:
            for b in bats:
                if b.get("health") is not None:
                    bh = b["health"]
                    b_ded = 0.0 if bh >= 85 else (12.0 if bh >= 70 else (28.0 if bh >= 50 else 50.0))
                    bat_checks.append(_make_check(
                        f"{b['name']} Capacity Retention", f"{bh:.1f}%", ">= 85% of design capacity",
                        "0 deduct >=85%, -12 (70–84%), -28 (50–69%), -50 (<50%)", 75.0, b_ded,
                        f"{C.battery_verdict(b)} ({b.get('wear') or 0:.1f}% wear)",
                        f"Full {b.get('full') or 0:.1f} {b['unit']} vs Design {b.get('design') or 0:.1f} {b['unit']}",
                        "GOOD" if b_ded == 0 else ("FAIR" if b_ded <= 12 else "POOR"),
                    ))
                    if b_ded >= 28:
                        bat_recs.append(f"Battery {b['name']} wear exceeds 30%; inspect for swelling and consider replacement.")
                if b.get("cycles") is not None:
                    cy = b["cycles"]
                    c_ded = 0.0 if cy < 400 else (8.0 if cy < 700 else 18.0)
                    bat_checks.append(_make_check(
                        f"{b['name']} Cycle Count", f"{cy:.0f} cycles", "< 400 cycles optimal",
                        "0 deduct <400, -8 (400–699), -18 (>=700)", 25.0, c_ded,
                        "Low cycle aging" if c_ded == 0 else f"High cycle count ({cy:.0f})",
                        f"Battery {b['name']}", "GOOD" if c_ded == 0 else "WARNING",
                    ))
        else:
            bat_missing.append("No internal battery exposed (desktop PC or missing ACPI battery)")
        add_comp("Battery", bat_checks, bat_missing, "High" if bat_checks else "Insufficient data", bat_recs, "Battery",
                 "Physical battery swelling or connector damage requires visual chassis/battery inspection.")
    except Exception as e:
        add_comp("Battery", [], [f"Battery evaluation error: {e}"], "Insufficient data", [], "Battery")

    # 7. Cooling
    cooling_phys = {"condition": "Thermal Envelope Nominal", "explanation": "Cooling checks incomplete."}
    try:
        cool_checks, cool_missing, cool_recs = [], [], []
        max_t = max((t["current"] for t in temps), default=None)
        cooling_phys = _assess_cooling_physical(pkg_temp, cpu_load, t_cnt, fans, h24.get("stats", {}))
        if max_t is not None:
            c_ded = 0.0 if max_t < 75 else (15.0 if max_t < 85 else 35.0)
            cool_checks.append(_make_check(
                "Peak System Sensor", f"{max_t:.1f} °C", "< 75 °C across all sensors",
                "0 deduct <75°C, -15 (75–84°C), -35 (>=85°C)", 65.0, c_ded,
                "All temperatures nominal" if c_ded == 0 else f"High thermal peak ({max_t:.1f}°C)",
                f"{len(temps)} temperature sensor(s)", "GOOD" if c_ded == 0 else "WARNING",
            ))
        else:
            cool_missing.append("Temperature sensors unavailable")
        if fans:
            stalled = [f for f in fans if f.get("rpm", 1) == 0 and (max_t or 0) > 65]
            f_ded = 25.0 if stalled else 0.0
            cool_checks.append(_make_check(
                "Fan Telemetry", f"{len(fans)} fan(s), max {max(f['rpm'] for f in fans):.0f} RPM", "Non-zero RPM under load (>65°C)",
                "-25 if fan reports 0 RPM while temp >65°C", 35.0, f_ded,
                "Cooling fans operational" if f_ded == 0 else "Fan reports 0 RPM under thermal load",
                ", ".join(f"{f['label']}={f['rpm']:.0f}RPM" for f in fans[:4]), "GOOD" if f_ded == 0 else "CRITICAL",
            ))
        else:
            cool_missing.append("Fan RPM sensors not exposed")
        if cooling_phys["condition"] != "Thermal Envelope Nominal":
            cool_recs.append(cooling_phys["explanation"])
        add_comp("Cooling", cool_checks, cool_missing, "High" if (temps and fans) else ("Moderate" if temps else "Insufficient data"),
                 cool_recs, "Sensors", cooling_phys["explanation"])
    except Exception as e:
        add_comp("Cooling", [], [f"Cooling evaluation error: {e}"], "Insufficient data", [], "Sensors")

    # 8. Motherboard
    try:
        mb_checks, mb_missing = [], []
        board_name = (C.read("/sys/class/dmi/id/board_vendor") + " " + C.read("/sys/class/dmi/id/board_name")).strip()
        if board_name:
            mb_checks.append(_make_check(
                "DMI / Firmware Identification", board_name, "Valid SMBIOS board & BIOS strings",
                "0 deduct if board/BIOS exposed", 60.0, 0.0,
                "Motherboard & BIOS metadata readable", f"BIOS {C.read('/sys/class/dmi/id/bios_version', 'n/a')}", "GOOD",
            ))
        else:
            mb_missing.append("SMBIOS motherboard strings unavailable")
        if mb_tel.get("voltages") or mb_tel.get("board_temps") or fans:
            mb_checks.append(_make_check(
                "Platform Sensor Bus", f"{len(mb_tel.get('voltages', []))} voltage · {len(mb_tel.get('board_temps', [])) + len(fans)} board/fan",
                "Hardware monitoring bus active", "0 deduct when platform sensors accessible", 40.0, 0.0,
                "SuperIO / SMM sensors operational", "hwmon platform sensors", "GOOD",
            ))
        else:
            mb_missing.append("Motherboard voltage rails / SuperIO sensors not exposed")
        add_comp("Motherboard", mb_checks, mb_missing, "Moderate" if mb_checks else "Insufficient data", [], "Deep Information", mb_tel.get("limitation_note", ""))
    except Exception as e:
        add_comp("Motherboard", [], [f"Motherboard evaluation error: {e}"], "Insufficient data", [], "Deep Information")

    # 9. Network
    try:
        net_checks, net_missing = [], []
        if lat.get("gateway"):
            ms = lat.get("latency_ms")
            loss = lat.get("loss_pct")
            if ms is not None:
                l_ded = 0.0 if (ms < 25 and (loss or 0) == 0) else (15.0 if (ms < 80 and (loss or 0) < 5) else 35.0)
                net_checks.append(_make_check(
                    "Gateway Latency & Loss", f"{ms:.1f} ms, {loss or 0:.0f}% loss", "< 25 ms, 0% loss",
                    "0 deduct <25ms/0% loss, -15 (<80ms), -35 (loss or >=80ms)", 60.0, l_ded,
                    "Clean local link" if l_ded == 0 else "Elevated latency or packet loss", f"ping {lat['gateway']}", "GOOD" if l_ded == 0 else "WARNING",
                ))
        else:
            net_missing.append("No active default gateway")
        if psutil:
            ni = psutil.net_io_counters()
            if ni:
                errs = ni.errin + ni.errout + ni.dropin + ni.dropout
                e_ded = 0.0 if errs < 50 else (10.0 if errs < 500 else 25.0)
                net_checks.append(_make_check(
                    "NIC Error / Drop Counters", f"{errs} total", "< 50 errors/drops since boot",
                    "0 deduct <50, -10 (<500), -25 (>=500)", 40.0, e_ded,
                    "Interface counters clean" if e_ded == 0 else "NIC packet drops/errors detected",
                    f"errin={ni.errin}, errout={ni.errout}, drop={ni.dropin + ni.dropout}", "GOOD" if e_ded == 0 else "WARNING",
                ))
        add_comp("Network", net_checks, net_missing, "High" if net_checks else "Limited", [], "Network")
    except Exception as e:
        add_comp("Network", [], [f"Network evaluation error: {e}"], "Insufficient data", [], "Network")

    # 10. Display
    try:
        disp_checks, disp_missing = [], []
        if disp:
            d0 = disp[0]
            disp_checks.append(_make_check(
                "Display Connector & EDID", f"{len(disp)} active ({d0['model']} {d0['resolution']})",
                "Active DRM/EDID display detected", "0 deduct when connected mode resolved", 100.0, 0.0,
                f"Refresh={d0['refresh_hz'] or 'n/a'} Hz, DPMS={d0['dpms']}", d0["connector"], "GOOD", "Detected",
            ))
        else:
            disp_missing.append("No active DRM/xrandr display connector detected (headless or restricted)")
        add_comp("Display", disp_checks, disp_missing, "Moderate" if disp else "Insufficient data", [], "Hardware",
                 "Physical dead pixels, backlight bleed, and panel burn-in cannot be detected by software — use the visual test screen.")
    except Exception as e:
        add_comp("Display", [], [f"Display evaluation error: {e}"], "Insufficient data", [], "Hardware")

    # 11. Peripherals
    try:
        dev_checks = []
        low_periph = [p for p in peripherals if p.get("capacity") is not None and p["capacity"] < 20]
        p_ded = min(40.0, len(low_periph) * 20.0)
        dev_checks.append(_make_check(
            "Connected Peripherals", f"{len(periph_inv)} peripheral(s) · {len(peripherals)} wireless battery",
            "All wireless peripheral batteries >= 20%", "-20 per wireless battery < 20%", 100.0, p_ded,
            "Peripherals healthy" if p_ded == 0 else f"Low wireless device battery: {low_periph[0]['name']}",
            "USB + ALSA + V4L2 + Bluetooth + UPower", "GOOD" if p_ded == 0 else "WARNING",
        ))
        dev_recs = [f"Recharge wireless peripheral: {low_periph[0]['name']} ({low_periph[0]['capacity']:.0f}%)."] if low_periph else []
        add_comp("Peripherals", dev_checks, [], "Moderate", dev_recs, "Devices",
                 "Mechanical key switches, mouse clicks, and speaker physical health require interactive user checks.")
    except Exception as e:
        add_comp("Peripherals", [], [f"Peripherals evaluation error: {e}"], "Insufficient data", [], "Devices")

    # 12. PCI/PCIe & Buses
    try:
        bus_checks, bus_missing = [], []
        if pcie:
            down = [x for x in pcie if x.get("bottleneck_warning") != "Optimal"]
            bus_checks.append(_make_check(
                "PCIe Link Negotiation", f"{len(pcie)} functions ({len(down)} below max speed right now)",
                "Links usable at their negotiated speed", "No score penalty: idle links normally slow down to save power (ASPM)",
                100.0, 0.0,
                "All active PCIe links optimal" if not down else f"{len(down)} link(s) currently below max speed (normal power saving at idle; re-check under load)",
                "/sys/bus/pci/devices/*/current_link_*", "GOOD", "Measured",
            ))
        else:
            bus_missing.append("No PCIe sysfs devices detected")
        add_comp("PCI/PCIe & Buses", bus_checks, bus_missing, "High" if pcie else "Insufficient data", [], "Hardware Architecture")
    except Exception as e:
        add_comp("PCI/PCIe & Buses", [], [f"PCIe evaluation error: {e}"], "Insufficient data", [], "Hardware Architecture")

    # 13. Operating System
    try:
        fu_ded = min(40.0, len(failed_units) * 15.0)
        kdistinct = _distinct_kernel_errors(kerr)
        # repeats of one message are a single problem seen many times: -4 per distinct message, -0.5 per extra repeat (max -6)
        ke_ded = min(30.0, len(kdistinct) * 4.0 + min(6.0, max(0, len(kerr) - len(kdistinct)) * 0.5))
        os_checks = [
            _make_check("Systemd Unit Stability", f"{len(failed_units)} failed", "0 failed systemd units", "-15/unit (cap 40)", 50.0, fu_ded,
                        "All enabled services healthy" if fu_ded == 0 else f"Failed: {', '.join(failed_units[:4])}", "systemctl --failed", "GOOD" if fu_ded == 0 else "WARNING"),
            _make_check("Kernel Error Log", f"{len(kerr)} error(s), {len(kdistinct)} distinct", "0 kernel errors this boot", "-4/distinct message, -0.5/repeat (cap 30)", 50.0, ke_ded,
                        "No kernel errors logged" if ke_ded == 0 else f"{len(kerr)} kernel error(s) this boot ({len(kdistinct)} distinct)", kerr[-1][:100] if kerr else "journalctl -k -p err", "GOOD" if ke_ded == 0 else "WARNING"),
        ]
        os_recs = [f"Inspect failed unit: systemctl status {failed_units[0]}"] if failed_units else []
        add_comp("Operating System", os_checks, [], "High", os_recs, "Startup & Boot")
    except Exception as e:
        add_comp("Operating System", [], [f"OS evaluation error: {e}"], "Insufficient data", [], "Startup & Boot")

    # 14. Software Environment
    try:
        u_ded = 0.0 if upg == 0 else (8.0 if upg < 15 else 20.0)
        reb = os.path.exists("/var/run/reboot-required")
        sw_checks = [
            _make_check("APT Package Updates", f"{upg} pending", "0 pending updates", "0 if 0, -8 (1–14), -20 (>=15)", 70.0, u_ded,
                        "Packages up to date" if u_ded == 0 else f"{upg} package updates pending", "apt list --upgradable", "GOOD" if u_ded == 0 else "FAIR"),
            _make_check("Reboot Pending Flag", "Required" if reb else "None", "No pending reboot", "-15 if /var/run/reboot-required exists", 30.0, 15.0 if reb else 0.0,
                        "No pending reboot" if not reb else "Kernel/core update awaits reboot", "/var/run/reboot-required", "GOOD" if not reb else "FAIR"),
        ]
        sw_recs = ["Run `sudo apt update && sudo apt upgrade` to install pending updates."] if upg > 0 else []
        add_comp("Software Environment", sw_checks, [], "High", sw_recs, "Software")
    except Exception as e:
        add_comp("Software Environment", [], [f"Software evaluation error: {e}"], "Insufficient data", [], "Software")

    # 15. Security
    try:
        crit_s = [f for f in sec_findings if f.get("severity") == "CRITICAL"]
        high_s = [f for f in sec_findings if f.get("severity") == "HIGH"]
        med_s = [f for f in sec_findings if f.get("severity") == "MEDIUM"]
        sec_ded = min(90.0, len(crit_s) * 30.0 + len(high_s) * 18.0 + len(med_s) * 8.0)
        sec_checks = [_make_check(
            "Security Posture Findings", f"{len(crit_s)} CRIT · {len(high_s)} HIGH · {len(med_s)} MED",
            "0 CRITICAL / 0 HIGH findings", "-30/CRIT, -18/HIGH, -8/MED (cap 90)", 100.0, sec_ded,
            "No critical/high exposures" if (not crit_s and not high_s) else f"Top: {(crit_s + high_s)[0]['title']}",
            f"{len(sec_findings)} checks · Firewall: {sec_res.get('firewall', {}).get('summary', 'n/a')}",
            "CRITICAL" if crit_s else ("POOR" if high_s else ("WARNING" if med_s else "GOOD")),
        )]
        sec_recs = [f"{f['title']}: {f['action']}" for f in (crit_s + high_s + med_s)[:3] if f.get("action")]
        add_comp("Security", sec_checks, [], "High", sec_recs, "Security")
    except Exception as e:
        add_comp("Security", [], [f"Security evaluation error: {e}"], "Insufficient data", [], "Security")

    # 16. Power & Thermal Systems
    try:
        pw_checks, pw_missing = [], []
        pl_cnt = throt.get("power_limit_count", 0)
        if mb_tel.get("thermal_zones") or bats:
            pl_ded = 0.0 if pl_cnt == 0 else min(20.0, pl_cnt * 2.0)
            pw_checks.append(_make_check(
                "Power Limit & Thermal Zones", f"{len(mb_tel.get('thermal_zones', []))} zone(s) · PL events={pl_cnt}",
                "0 sustained power-limit throttling events", "-2 per power-limit event (cap 20)", 100.0, pl_ded,
                "Power delivery & thermal trip envelope normal" if pl_ded == 0 else "CPU package hit power-limit throttling",
                f"Cooling condition: {cooling_phys['condition']}", "GOOD" if pl_ded == 0 else "FAIR",
            ))
        else:
            pw_missing.append("No ACPI thermal zones or power supplies exposed")
        add_comp("Power & Thermal Systems", pw_checks, pw_missing, "Moderate" if pw_checks else "Insufficient data", [], "Sensors", cooling_phys["explanation"])
    except Exception as e:
        add_comp("Power & Thermal Systems", [], [f"Power evaluation error: {e}"], "Insufficient data", [], "Sensors")

    # Normalize weights across available components ONLY
    avail = [c for c in components.values() if c["score"] is not None]
    avail_weight_sum = sum(c["base_weight"] for c in avail) or 1.0
    for c in avail:
        c["effective_weight"] = round(c["base_weight"] / avail_weight_sum, 4)

    overall_health = round(sum(c["score"] * c["effective_weight"] for c in avail), 1) if avail else 0.0
    coverage_pct = round(avail_weight_sum * 100.0, 0)
    confidence_label = (
        "High confidence" if coverage_pct >= 88
        else ("Moderate confidence" if coverage_pct >= 68
              else ("Limited confidence" if coverage_pct >= 45 else "Insufficient data"))
    )

    # Separate Overall PC Performance
    try:
        bench_hist = T.query_benchmarks(40)
    except Exception:
        bench_hist = []
    cpu_benches = [b for b in bench_hist if "CPU Multi" in b.get("component", "")]
    latest_cpu_bench = cpu_benches[0] if cpu_benches else None
    peak_cpu_bench = max(cpu_benches, key=lambda b: b.get("score", 0.0)) if cpu_benches else None
    bench_vs_peak_pct = (
        round((latest_cpu_bench["score"] / peak_cpu_bench["score"]) * 100.0, 1)
        if latest_cpu_bench and peak_cpu_bench and peak_cpu_bench.get("score", 0.0) > 0
        else None
    )

    # Use a smoothed load (blend of the 100 ms sample and the 1-min load average) so the CLI and GUI agree
    try:
        _l1 = os.getloadavg()[0] / max(1, os.cpu_count() or 1) * 100.0
    except Exception:
        _l1 = cpu_load
    cpu_load_smooth = min(100.0, 0.4 * cpu_load + 0.6 * min(100.0, _l1))
    cpu_headroom = max(0.0, 100.0 - cpu_load_smooth * 0.45)
    mem_headroom = max(0.0, 100.0 - ((vm.percent - 50.0) * 1.1 if vm and vm.percent > 50 else 0.0))
    try:
        ct_pct = psutil.cpu_times_percent(interval=None) if psutil else None
        io_wait = float(getattr(ct_pct, "iowait", 0.0) or 0.0) if ct_pct else 0.0
    except Exception:
        io_wait = 0.0
    io_headroom = max(0.0, 100.0 - io_wait * 3.0)
    thermal_perf = 100.0 if (pkg_temp is None or pkg_temp < 80) else (70.0 if pkg_temp < 90 else 40.0)
    overall_perf = cpu_headroom * 0.35 + mem_headroom * 0.30 + io_headroom * 0.20 + thermal_perf * 0.15
    if bench_vs_peak_pct is not None:
        # Capability: how close the latest CPU benchmark is to this machine's own best run
        overall_perf = overall_perf * 0.75 + min(100.0, bench_vs_peak_pct) * 0.25
    overall_perf = round(overall_perf, 1)

    perf_breakdown = {
        "cpu_headroom": round(cpu_headroom, 1),
        "memory_headroom": round(mem_headroom, 1),
        "io_headroom": round(io_headroom, 1),
        "thermal_headroom": round(thermal_perf, 1),
        "latest_benchmark": latest_cpu_bench,
        "peak_benchmark": peak_cpu_bench,
        "bench_vs_peak_pct": bench_vs_peak_pct,
        "explanation": (
            "Responsiveness blends live headroom (smoothed CPU load, RAM, I/O wait, thermals) with benchmark-vs-own-best when available. It measures real-time execution headroom and responsiveness separately from hardware wear. "
            f"CPU load is {cpu_load:.1f}% (note: sustained heavy workload reduces idle headroom without implying hardware damage)."
        ),
    }

    # Human-readable Final Assessment + Multi-window historical comparison
    weak_comps = sorted([c for c in avail if c["score"] < 80], key=lambda x: x["score"])
    healthy_comps = [c["name"] for c in avail if c["score"] >= 85]
    top_deductions = sorted(
        [{"component": c["name"], **chk} for c in avail for chk in c["checks"] if chk["points_deducted"] > 0],
        key=lambda x: -x["points_deducted"],
    )
    all_recs = []
    for c in weak_comps + avail:
        for r in c["recommendations"]:
            if r not in all_recs:
                all_recs.append(r)

    try:
        trend = T.query_health_trend()
    except Exception:
        trend = {"latest": None, "previous": None, "newly_detected": [], "resolved": [], "persistent": []}
    prev_h = trend["previous"]["overall_health"] if trend.get("previous") else None
    delta_txt = ""
    if prev_h is not None:
        diff = round(overall_health - prev_h, 1)
        delta_txt = f" ({'+' if diff >= 0 else ''}{diff} since previous scan)"

    assessment = {
        "is_healthy": f"{'Yes — overall system condition is ' + score_to_status(overall_health) if overall_health >= 75 else 'Attention recommended — system condition is ' + score_to_status(overall_health)} ({overall_health}/100{delta_txt}).",
        "important_problems": [f"{f['title']} ({f['severity']})" for f in all_findings] or [f"{c['name']} ({c['score']}/100)" for c in weak_comps[:3]] or ["No critical hardware or stability faults detected."],
        "normal_components": ", ".join(healthy_comps) if healthy_comps else "None above 85/100",
        "attention_components": ", ".join(f"{c['name']} ({c['score']}/100)" for c in weak_comps) or "None",
        "biggest_deductions": [f"{d['component']} -> {d['metric']}: -{d['points_deducted']} pts ({d['deduction_reason']})" for d in top_deductions[:5]] or ["No deductions applied."],
        "trend_summary": (
            f"Newly detected: {len(trend.get('newly_detected', []))} · Resolved: {len(trend.get('resolved', []))} · Persistent: {len(trend.get('persistent', []))}"
            if prev_h is not None else "First recorded health baseline; subsequent scans will track degradation/improvement trends."
        ),
        "cooling_physical_assessment": cooling_phys,
        "investigate_first": all_recs[0] if all_recs else "System is nominal across evaluated hardware and OS probes.",
        "recommendations": all_recs[:6] or ["Keep periodic system updates applied and monitor peak temperatures under heavy load."],
    }

    report = {
        "ts": time.time(),
        "overall_health": overall_health,
        "overall_status": score_to_status(overall_health),
        "overall_performance": overall_perf,
        "performance_status": score_to_status(overall_perf),
        "performance_breakdown": perf_breakdown,
        "confidence_label": confidence_label,
        "coverage_pct": coverage_pct,
        "components": components,
        "findings": all_findings + [f for f in sec_findings if f.get("severity") in ("CRITICAL", "HIGH")],
        "firewall": sec_res.get("firewall", {"any_active": False, "summary": "Unavailable", "stacks": []}),
        "cooling_assessment": cooling_phys,
        "assessment": assessment,
        "trend": trend,
    }
    try:
        T.record_health_snapshot(report)
    except Exception:
        pass
    _LAST_EVAL = (time.time(), report)
    return report
