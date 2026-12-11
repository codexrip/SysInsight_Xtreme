# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Advanced Intelligent Diagnostic Engine v0.2.0 (Section 14 & Section 22).

Synthesizes live metrics, historical telemetry, hardware architecture, SMART,
battery curves, cooling physical indicators, startup blame, and security posture
into actionable findings.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import architecture as A
import collectors as C
import health_engine as H
import tracker as T


def _safe_fut(fut, default, timeout: float = 15.0):
    try:
        return fut.result(timeout=timeout)
    except Exception:
        return default


def run_diagnostics(allow_prompt: bool = False, health: dict | None = None) -> dict:
    health = health if health is not None else H.evaluate_all(allow_prompt=allow_prompt)

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_h24 = pool.submit(T.query_telemetry_window, 24.0)
        f_h7d = pool.submit(T.query_telemetry_window, 24.0 * 7)
        f_pcie = pool.submit(A.pcie_topology)
        f_boot = pool.submit(C.boot_info)
        f_bats = pool.submit(C.battery)
        f_sens = pool.submit(C.sensors)
        f_gpus = pool.submit(C.gpu_live, False)
        f_crashes = pool.submit(C.crash_reports)
        f_upg = pool.submit(C.packages_upgradable_count)
        f_vulns = pool.submit(C.cpu_vulnerabilities)

        h24 = _safe_fut(f_h24, {"stats": {}})
        h7d = _safe_fut(f_h7d, {"stats": {}})
        pcie = _safe_fut(f_pcie, [])
        boot = _safe_fut(f_boot, {"total": None, "blame": []})
        bats = _safe_fut(f_bats, [])
        temps, fans = _safe_fut(f_sens, ([], []))
        gpus = _safe_fut(f_gpus, [])
        crashes = _safe_fut(f_crashes, [])
        upg_count = _safe_fut(f_upg, 0)
        vulns = _safe_fut(f_vulns, [])

    diagnostics: list[dict] = []

    def add(category: str, severity: str, title: str, explanation: str, evidence: str, recommendation: str) -> None:
        diagnostics.append({
            "category": category,
            "severity": severity,
            "title": title,
            "explanation": explanation,
            "evidence": evidence,
            "recommendation": recommendation,
        })

    # 1. Thermal Anomaly, Throttling & Cooling Condition (Section 12)
    try:
        peak_24h = h24.get("stats", {}).get("max_temp_c", {}).get("max")
        throt_24h = h24.get("stats", {}).get("throttle_events", 0)
        cool_phys = health.get("cooling_assessment", {})
        if throt_24h and throt_24h > 0:
            add(
                "Thermal & Cooling", "HIGH",
                f"Thermal throttling detected in {throt_24h} historical sample(s)",
                cool_phys.get("explanation", "CPU frequencies were forcibly reduced to protect silicon."),
                f"24h peak temperature={peak_24h}°C, throttle samples={throt_24h}",
                " | ".join(cool_phys.get("manual_checklist", [])) or "Verify fan airflow and heatsink vents.",
            )
        elif peak_24h is not None and peak_24h >= 85:
            add(
                "Thermal & Cooling", "MEDIUM",
                f"Elevated 24-hour thermal peak ({peak_24h:.1f}°C)",
                cool_phys.get("explanation", "Temperatures approached throttle territory during the past 24h."),
                f"Max recorded sensor temp: {peak_24h:.1f}°C",
                "Monitor cooling curve under sustained CPU/GPU workloads.",
            )
        else:
            add(
                "Thermal & Cooling", "INFORMATIONAL",
                "Thermal envelope stable",
                cool_phys.get("explanation", "No thermal throttling or dangerous temperature spikes observed."),
                f"Active sensors={len(temps)}, Fans={len(fans)}",
                "No cooling intervention required.",
            )
    except Exception:
        pass

    # 2. CPU Microcode & Mitigations
    try:
        unmitigated = [v for v in vulns if v.get("vulnerable")]
        if unmitigated:
            add(
                "CPU Security", "MEDIUM",
                f"{len(unmitigated)} CPU mitigation(s) incomplete",
                "One or more kernel speculative execution mitigations report vulnerable.",
                ", ".join(f"{v['name']}={v['status'][:40]}" for v in unmitigated[:3]),
                "Install latest `intel-microcode`/`amd64-microcode` & kernel updates.",
            )
    except Exception:
        pass

    # 3. PCIe Link Speed Check (ASPM-aware)
    try:
        mismatches = [d for d in pcie if d.get("bottleneck_warning") != "Optimal"]
        if mismatches:
            d0 = mismatches[0]
            add(
                "Hardware & Bus Link", "LOW",
                f"{len(mismatches)} PCIe device(s) below max link spec while active",
                "A non-suspended PCIe device is currently at a lower speed or lane width than max (often ASPM power saving while idle).",
                f"{d0['device']}: current {d0['current_link']} vs max {d0['max_link']}",
                "Re-check under active GPU/NVMe load to separate normal ASPM from lane defects.",
            )
    except Exception:
        pass

    # 4. Discrete GPU Sleep State Verification (Intel HD 4600 + AMD FirePro M6100 / Optimus)
    try:
        suspended_gpus = [g for g in gpus if g.get("power_state") == "suspended"]
        if suspended_gpus:
            add(
                "Power & Graphics", "INFORMATIONAL",
                f"Discrete GPU power-gated cleanly ({suspended_gpus[0]['name']})",
                "Secondary discrete GPU is in runtime-suspend (D3cold) while idle, saving battery and thermals.",
                suspended_gpus[0].get("note", ""),
                "Run GPU-intensive programs with `DRI_PRIME=1` (or PRIME offload) when needed.",
            )
    except Exception:
        pass

    # 5. Battery Degradation Analysis (all batteries)
    try:
        for b in bats:
            h = b.get("health")
            if h is not None:
                if h < 70:
                    add(
                        "Battery Aging", "HIGH",
                        f"{b['name']} capacity degraded ({h:.1f}% remaining)",
                        f"Holds {b.get('full') or 0:.1f} {b['unit']} vs {b.get('design') or 0:.1f} {b['unit']} original design.",
                        f"Wear={b.get('wear') or 0:.1f}%, Cycles={b.get('cycles', 'n/a')}",
                        "Inspect physically for swelling and consider replacing the battery pack.",
                    )
                elif h < 85:
                    add(
                        "Battery Aging", "LOW",
                        f"{b['name']} moderate wear ({b.get('wear') or 0:.1f}% worn)",
                        "Expected lithium-ion aging; runtime is proportionally shorter than new.",
                        f"Health={h:.1f}%, Cycles={b.get('cycles', 'n/a')}",
                        "Use AC charge thresholds (e.g., 80% max) if supported by BIOS.",
                    )
    except Exception:
        pass

    # 6. Startup & Boot Impact
    try:
        if boot.get("total") and boot["total"] > 35:
            slowest = boot["blame"][0] if boot.get("blame") else (0, "unknown")
            add(
                "Startup Performance", "MEDIUM",
                f"Slow boot duration ({boot['total']:.1f}s)",
                f"Boot time exceeds 35s; top contributor is {slowest[1]} ({slowest[0]:.1f}s).",
                f"Userspace/Firmware total={boot['total']:.1f}s",
                f"Inspect `{slowest[1]}` with `systemd-analyze critical-chain` before changing services.",
            )
    except Exception:
        pass

    # 7. CPU Governor & Performance Scaling
    try:
        gov = C.read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "")
        if gov == "powersave":
            add(
                "Performance Tuning", "INFORMATIONAL",
                "CPU governor set to 'powersave'",
                "Balances efficiency and dynamic turbo scaling via scaling driver.",
                "scaling_governor=powersave",
                "Select 'performance' temporarily for sustained compile/render workloads.",
            )
    except Exception:
        pass

    # 8. Software & Crashes (fast checks — avoids 4-package-manager full inventory blocking Diagnostics)
    try:
        if crashes:
            add(
                "Software Stability", "MEDIUM",
                f"{len(crashes)} crash dump(s) found in /var/crash",
                "System crash reporter recorded prior application or kernel crash reports.",
                ", ".join(c["file"] for c in crashes[:3]),
                "Inspect or remove stale /var/crash files after reviewing root cause.",
            )
        if upg_count >= 15:
            add(
                "Software Maintenance", "MEDIUM",
                f"{upg_count} pending APT package upgrades",
                "Accumulated pending updates may contain security or driver stability fixes.",
                f"apt list --upgradable -> {upg_count}",
                "Run `sudo apt update && sudo apt upgrade`.",
            )
    except Exception:
        pass

    # 9. Critical/High Health Engine Findings
    for f in health.get("findings", []):
        add(
            f.get("component", "System"),
            f.get("severity", "MEDIUM"),
            f.get("title", "Diagnostic finding"),
            f.get("impact", ""),
            f.get("evidence", ""),
            f.get("action", "Inspect component tab."),
        )

    return {
        "health_summary": health.get("assessment", {}),
        "overall_health": health.get("overall_health"),
        "overall_performance": health.get("overall_performance"),
        "diagnostics": diagnostics,
        "telemetry_7d_stats": h7d.get("stats", {}),
    }
