# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Smart Notify Engine v0.2.0 (Section 18).

Intelligent, deduplicated, hysteresis-aware alerting across:
  - Hardware (CPU/GPU thermals, throttling, fans, RAM, SMART/disk, battery, USB changes)
  - Software (crashes, failed units, pending updates, app limits)
  - Security (firewall state changes, new exposed listening ports, auth anomalies)
  - System (kernel errors, disk space, load spikes)
  - Screen-time (daily limit, per-app daily limits, continuous active session break reminders)

Persists alerts in SQLite (`tracker.py`), tracks active alert states in KV to prevent spam,
supports quiet hours, cooldowns, recovery notifications, and user acknowledgment.
"""
from __future__ import annotations

import json
import time
from datetime import datetime

import tracker as T


def _in_quiet_hours(settings: dict, now_dt: datetime | None = None) -> bool:
    if not settings.get("quiet_hours_enabled", False):
        return False
    dt = now_dt or datetime.now()
    cur_min = dt.hour * 60 + dt.minute

    def _parse_hm(txt: str, fallback: int) -> int:
        try:
            hh, mm = txt.strip().split(":", 1)
            return int(hh) * 60 + int(mm)
        except Exception:
            return fallback

    start_m = _parse_hm(str(settings.get("quiet_start", "22:00")), 22 * 60)
    end_m = _parse_hm(str(settings.get("quiet_end", "07:00")), 7 * 60)
    if start_m == end_m:
        return False
    if start_m < end_m:
        return start_m <= cur_min < end_m
    # Overnight window (e.g. 22:00 -> 07:00)
    return cur_min >= start_m or cur_min < end_m


def _get_rule_state(rule_key: str) -> dict:
    raw = T.get_kv(f"notify_state:{rule_key}")
    if raw:
        try:
            return json.loads(raw)
        except Exception:
            pass
    return {"active": False, "severity": "", "last_ts": 0.0}


def _set_rule_state(rule_key: str, active: bool, severity: str = "") -> None:
    T.set_kv(f"notify_state:{rule_key}", json.dumps({
        "active": active, "severity": severity, "last_ts": time.time(),
    }))


def trigger_rule(
    rule_key: str,
    category: str,
    severity: str,
    title: str,
    detail: str,
    desktop_urgency: str = "normal",
    now_dt: datetime | None = None,
) -> bool:
    """Record an alert only if state escalated or cooldown elapsed; send notification respecting quiet hours."""
    settings = T.get_settings()
    cat_flag = {
        "Hardware": "cat_hardware",
        "Thermal": "cat_hardware",
        "Battery": "cat_hardware",
        "CPU": "cat_hardware",
        "Memory": "cat_hardware",
        "Storage": "cat_system",
        "Software": "cat_software",
        "Security": "cat_security",
        "System": "cat_system",
        "Screen Time": "cat_screentime",
    }.get(category, "cat_system")
    if not settings.get(cat_flag, True):
        return False

    cooldown = max(30, int(settings.get("notify_cooldown_sec", 300)))
    st = _get_rule_state(rule_key)
    now = time.time()
    escalated = (not st["active"]) or (severity == "CRITICAL" and st["severity"] != "CRITICAL")
    if not escalated and (now - st.get("last_ts", 0.0)) < cooldown:
        return False

    T.record_alert(severity, category, title, detail, rule_key=rule_key, resolved=0)
    _set_rule_state(rule_key, True, severity)

    if not _in_quiet_hours(settings, now_dt=now_dt) or severity == "CRITICAL":
        T.notify_desktop(f"SysInsight: {title}", detail, urgency=desktop_urgency, cooldown_sec=cooldown)
    return True


def recover_rule(rule_key: str, category: str, title: str, detail: str, now_dt: datetime | None = None) -> bool:
    """Issue a single recovery notification when a previously active condition clears."""
    st = _get_rule_state(rule_key)
    if not st.get("active"):
        return False
    _set_rule_state(rule_key, False, "")
    T.record_alert("INFORMATIONAL", category, title, detail, rule_key=rule_key, resolved=1)
    settings = T.get_settings()
    if not _in_quiet_hours(settings, now_dt=now_dt):
        T.notify_desktop(f"SysInsight Recovered: {title}", detail, urgency="low", cooldown_sec=60)
    return True


def evaluate_telemetry_alerts(
    sample: dict,
    fans: list[dict] | None = None,
    bats: list[dict] | None = None,
    disks: list[dict] | None = None,
    continuous_session_sec: float = 0.0,
    usage_summary: dict | None = None,
    now_dt: datetime | None = None,
) -> list[str]:
    """Evaluate telemetry metrics + screen-time limits with hysteresis & recovery."""
    settings = T.get_settings()
    fired: list[str] = []

    # 1. Thermal alert with hysteresis
    max_t = sample.get("max_temp")
    crit_c = float(settings.get("temp_crit_c", 92.0))
    warn_c = float(settings.get("temp_warn_c", 80.0))
    hyst_c = float(settings.get("temp_hysteresis_c", 4.0))
    if max_t is not None:
        if max_t >= crit_c:
            if trigger_rule(
                "thermal_peak", "Thermal", "CRITICAL",
                "Critical temperature spike",
                f"Peak temperature reached {max_t:.1f}°C (threshold {crit_c:.0f}°C).",
                desktop_urgency="critical", now_dt=now_dt,
            ):
                fired.append("thermal_peak:CRITICAL")
        elif max_t >= warn_c:
            if trigger_rule(
                "thermal_peak", "Thermal", "WARNING",
                "Elevated system temperature",
                f"Peak temperature is {max_t:.1f}°C (warning threshold {warn_c:.0f}°C).",
                desktop_urgency="normal", now_dt=now_dt,
            ):
                fired.append("thermal_peak:WARNING")
        elif max_t <= (warn_c - hyst_c):
            if recover_rule(
                "thermal_peak", "Thermal",
                "Temperatures returned to normal",
                f"Peak temperature cooled down to {max_t:.1f}°C.",
                now_dt=now_dt,
            ):
                fired.append("thermal_peak:RECOVERED")

    # 2. CPU thermal throttling
    if sample.get("throttled"):
        if trigger_rule(
            "cpu_throttle", "CPU", "HIGH",
            "CPU thermal throttling detected",
            "Kernel thermal throttle counters increased due to high silicon temperature.",
            desktop_urgency="normal", now_dt=now_dt,
        ):
            fired.append("cpu_throttle:HIGH")
    else:
        recover_rule("cpu_throttle", "CPU", "Thermal throttling cleared", "No active throttling condition.", now_dt=now_dt)

    # 3. Fan anomaly (0 RPM when temp > 65°C)
    if fans and max_t is not None:
        stalled = [f for f in fans if f.get("rpm", 1) == 0 and max_t > 65]
        if stalled:
            if trigger_rule(
                "fan_stalled", "Hardware", "CRITICAL",
                "Cooling fan stalled under load",
                f"{stalled[0]['label']} reports 0 RPM while temperature is {max_t:.1f}°C.",
                desktop_urgency="critical", now_dt=now_dt,
            ):
                fired.append("fan_stalled:CRITICAL")
        else:
            recover_rule("fan_stalled", "Hardware", "Fan rotation normal", "All detected fans report active RPM.", now_dt=now_dt)

    # 4. RAM pressure
    mem_pct = sample.get("mem_pct")
    ram_warn = float(settings.get("ram_warn_pct", 85.0))
    ram_crit = float(settings.get("ram_crit_pct", 94.0))
    if mem_pct is not None:
        if mem_pct >= ram_crit:
            if trigger_rule(
                "ram_pressure", "Memory", "HIGH",
                "Critical RAM pressure",
                f"Memory usage reached {mem_pct:.1f}% (>= {ram_crit:.0f}%).",
                desktop_urgency="normal", now_dt=now_dt,
            ):
                fired.append("ram_pressure:HIGH")
        elif mem_pct >= ram_warn:
            if trigger_rule(
                "ram_pressure", "Memory", "WARNING",
                "High RAM usage",
                f"Memory usage is {mem_pct:.1f}% (>= {ram_warn:.0f}%).",
                desktop_urgency="low", now_dt=now_dt,
            ):
                fired.append("ram_pressure:WARNING")
        elif mem_pct <= (ram_warn - 6.0):
            recover_rule("ram_pressure", "Memory", "Memory pressure normalized", f"RAM usage dropped to {mem_pct:.1f}%.", now_dt=now_dt)

    # 5. Battery low charge & wear
    if bats:
        b = bats[0]
        cap = b.get("capacity")
        low_pct = float(settings.get("battery_low_pct", 20.0))
        if cap is not None:
            if b.get("status") == "Discharging" and cap <= low_pct:
                if trigger_rule(
                    "battery_low", "Battery", "WARNING",
                    "Low battery warning",
                    f"Battery charge at {cap:.0f}% ({b.get('time_h') or 0:.1f}h remaining).",
                    desktop_urgency="normal", now_dt=now_dt,
                ):
                    fired.append("battery_low:WARNING")
            elif b.get("status") in ("Charging", "Full") or cap >= (low_pct + 5.0):
                recover_rule("battery_low", "Battery", "Battery charging / healthy reserve", f"Battery now {cap:.0f}% ({b.get('status')}).", now_dt=now_dt)

        wear = b.get("wear")
        wear_lim = float(settings.get("battery_wear_warn_pct", 30.0))
        if wear is not None and wear >= wear_lim:
            if trigger_rule(
                "battery_wear", "Battery", "MEDIUM",
                "Significant battery wear",
                f"Cumulative battery wear is {wear:.1f}% (threshold {wear_lim:.0f}%).",
                desktop_urgency="low", now_dt=now_dt,
            ):
                fired.append("battery_wear:MEDIUM")

    # 6. Disk free space warning
    if disks:
        d_warn = float(settings.get("disk_warn_pct", 85.0))
        d_crit = float(settings.get("disk_crit_pct", 94.0))
        fullest = max(disks, key=lambda d: d.get("percent", 0))
        pct = fullest.get("percent", 0)
        if pct >= d_crit:
            if trigger_rule(
                "disk_space", "Storage", "CRITICAL",
                f"Partition {fullest['mount']} critically full",
                f"{fullest['mount']} is {pct:.0f}% full.",
                desktop_urgency="critical", now_dt=now_dt,
            ):
                fired.append("disk_space:CRITICAL")
        elif pct >= d_warn:
            if trigger_rule(
                "disk_space", "Storage", "WARNING",
                f"Low disk space on {fullest['mount']}",
                f"{fullest['mount']} is {pct:.0f}% full.",
                desktop_urgency="normal", now_dt=now_dt,
            ):
                fired.append("disk_space:WARNING")
        elif pct < (d_warn - 5.0):
            recover_rule("disk_space", "Storage", "Disk space recovered", f"Highest partition usage is now {pct:.0f}%.", now_dt=now_dt)

    # 7. Screen-time daily limit, continuous session break, and per-app limits
    if usage_summary:
        days = usage_summary.get("days") or []
        today_sec = usage_summary.get("screen", {}).get(days[-1], 0.0) if days else 0.0
        daily_lim_min = int(settings.get("daily_screen_limit_min", 0) or 0)
        if daily_lim_min > 0 and today_sec >= daily_lim_min * 60:
            if trigger_rule(
                "screen_daily_limit", "Screen Time", "WARNING",
                "Daily screen-time limit reached",
                f"Active screen time today is {today_sec / 60:.0f} min (limit {daily_lim_min} min).",
                desktop_urgency="normal", now_dt=now_dt,
            ):
                fired.append("screen_daily_limit:WARNING")

        cont_min = int(settings.get("continuous_session_min", 0) or 0)
        if cont_min > 0 and continuous_session_sec >= cont_min * 60:
            if trigger_rule(
                "screen_continuous", "Screen Time", "INFORMATIONAL",
                "Long continuous active session",
                f"You have been active continuously for {continuous_session_sec / 60:.0f} min. Consider taking a short eye/stretch break.",
                desktop_urgency="low", now_dt=now_dt,
            ):
                fired.append("screen_continuous:INFO")

        try:
            app_limits = json.loads(settings.get("app_limits_json", "{}") or "{}")
        except Exception:
            app_limits = {}
        focus_today = dict(usage_summary.get("focus_today") or [])
        run_today = dict(usage_summary.get("run_today") or [])
        for app_name, lim_min in app_limits.items():
            try:
                lim_sec = float(lim_min) * 60.0
            except Exception:
                continue
            if lim_sec <= 0:
                continue
            used_sec = focus_today.get(app_name) or run_today.get(app_name) or 0.0
            if used_sec >= lim_sec:
                if trigger_rule(
                    f"app_limit:{app_name}", "Screen Time", "WARNING",
                    f"App usage limit reached: {app_name}",
                    f"{app_name} reached {used_sec / 60:.0f} min today (limit {float(lim_min):.0f} min).",
                    desktop_urgency="normal", now_dt=now_dt,
                ):
                    fired.append(f"app_limit:{app_name}")

    return fired


def evaluate_security_and_system_changes(
    ports: list[dict],
    firewall_summary: str,
    failed_units: list[str],
    upgradable_count: int,
    smart_list: list[dict] | None = None,
) -> list[str]:
    """Detect changes in firewall posture, exposed ports, SMART failures, or systemd failures."""
    fired: list[str] = []

    # Firewall change tracking
    prev_fw = T.get_kv("last_fw_summary")
    if prev_fw is not None and prev_fw != firewall_summary:
        if trigger_rule(
            "fw_change", "Security", "HIGH",
            "Firewall posture changed",
            f"Firewall state changed from '{prev_fw}' to '{firewall_summary}'.",
            desktop_urgency="normal",
        ):
            fired.append("fw_change")
    T.set_kv("last_fw_summary", firewall_summary)

    # New exposed TCP ports
    cur_exp = sorted(f"{p['port']}/{p['process']}" for p in ports if p.get("exposed") and p.get("proto") == "TCP")
    prev_exp_raw = T.get_kv("last_exposed_ports")
    if prev_exp_raw is not None:
        try:
            prev_exp = set(json.loads(prev_exp_raw))
        except Exception:
            prev_exp = set()
        new_ports = sorted(set(cur_exp) - prev_exp)
        if new_ports:
            if trigger_rule(
                f"new_port:{new_ports[0]}", "Security", "MEDIUM",
                "New network-listening service detected",
                f"Newly exposed TCP socket(s): {', '.join(new_ports[:5])}",
                desktop_urgency="normal",
            ):
                fired.append("new_port")
    T.set_kv("last_exposed_ports", json.dumps(cur_exp))

    # Failed systemd units
    if failed_units:
        if trigger_rule(
            "systemd_failed", "Software", "HIGH",
            f"{len(failed_units)} failed systemd service(s)",
            f"Failed unit(s): {', '.join(failed_units[:4])}",
            desktop_urgency="normal",
        ):
            fired.append("systemd_failed")
    else:
        recover_rule("systemd_failed", "Software", "All systemd units healthy", "No failed systemd units remain.")

    # Pending updates notification (quiet, high threshold to avoid noise)
    if upgradable_count >= 25:
        if trigger_rule(
            "apt_updates", "Software", "LOW",
            f"{upgradable_count} package updates available",
            "Run `sudo apt update && sudo apt upgrade` to install pending updates.",
            desktop_urgency="low",
        ):
            fired.append("apt_updates")

    # SMART health warning
    for sm in (smart_list or []):
        if sm.get("smart_passed") is False or (sm.get("reallocated") or 0) > 0:
            if trigger_rule(
                f"smart:{sm['disk']}", "Hardware", "CRITICAL",
                f"Storage SMART health alert on /dev/{sm['disk']}",
                f"passed={sm.get('smart_passed')}, reallocated={sm.get('reallocated')}, wear={sm.get('wear_pct')}%",
                desktop_urgency="critical",
            ):
                fired.append(f"smart:{sm['disk']}")

    return fired
