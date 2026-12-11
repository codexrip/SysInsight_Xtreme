# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Insights: "why is it slow right now?" and findings mined from the logged telemetry history.

The rule functions are pure (they take plain dicts / rows) so they can be unit-tested with synthetic
data; `gather_context()` and `load_history()` collect the real inputs.
"""
from __future__ import annotations

import os
import statistics
import time

SEV_ORDER = {"high": 0, "med": 1, "low": 2, "info": 3, "ok": 4}


def fmt_bytes(n: float) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024.0
    return f"{n:.1f} TB"


# ------------------------------------------------------------------ live diagnosis
def why_slow(ctx: dict) -> dict:
    R: list[dict] = []

    def add(score, sev, title, detail, fix=""):
        R.append({"score": score, "severity": sev, "title": title, "detail": detail, "fix": fix})

    cpu_t, fan, gt = ctx.get("cpu_temp"), ctx.get("fan_cpu"), ctx.get("gpu_temp")
    cur, mx = ctx.get("cpu_mhz"), ctx.get("cpu_mhz_max")
    slowed = bool(cur and mx and cur < 0.75 * mx)
    cpu_total, ncpu = ctx.get("cpu_total", 0.0), ctx.get("ncpu", 1)
    apps = ctx.get("apps", [])                         # (name, cpu%, mem_bytes)

    if cpu_t is not None and cpu_t >= 85:
        add(90 + (5 if slowed else 0), "high", f"The CPU is very hot ({cpu_t:.0f}°C)",
            "At this temperature the CPU lowers its own speed to protect itself, which makes everything feel slow."
            + (f" It is running at {cur:.0f} MHz of {mx:.0f} MHz." if slowed else ""),
            "Close heavy apps, make sure the vents are not blocked, and clean the fans if this keeps happening.")
    elif cpu_t is not None and cpu_t >= 75 and slowed:
        add(70, "med", f"The CPU is warm ({cpu_t:.0f}°C) and has slowed down",
            f"Running at {cur:.0f} MHz of {mx:.0f} MHz.", "Check airflow and the power profile.")
    if fan is not None and fan == 0 and cpu_t is not None and cpu_t >= 70:
        add(98, "high", "The CPU fan is not spinning while the CPU is hot",
            f"CPU is at {cpu_t:.0f}°C and the fan reports 0 RPM.",
            "Check the fan for blockage or failure; this is the most common cause of overheating.")
    top_cpu = sorted(apps, key=lambda a: -a[1])
    if cpu_total >= 50 and top_cpu and top_cpu[0][1] >= 10:
        a = top_cpu[0]
        others = ", ".join(f"{x[0]} {x[1]:.0f}%" for x in top_cpu[1:4] if x[1] >= 2)
        add(55 + cpu_total / 4, "med" if cpu_total < 85 else "high", f"{a[0]} is using {a[1]:.0f}% of the CPU",
            f"Total CPU use is {cpu_total:.0f}%." + (f" Next biggest: {others}." if others else ""),
            f"Close or restart {a[0]} (Processes page).")
    mem_pct = ctx.get("mem_pct", 0.0)
    top_mem = sorted(apps, key=lambda a: -a[2])
    if mem_pct >= 85 and top_mem:
        a = top_mem[0]
        add(60 + (mem_pct - 85), "med" if mem_pct < 93 else "high", f"Memory is almost full ({mem_pct:.0f}%)",
            f"{a[0]} uses {fmt_bytes(a[2])}. Free: {fmt_bytes(ctx.get('mem_avail', 0))}.",
            f"Close {a[0]} or other big apps; consider adding RAM.")
    if ctx.get("swap_total") and ctx.get("swap_pct", 0) >= 30:
        add(65, "med", f"The system is swapping ({ctx['swap_pct']:.0f}% of swap used)",
            "Using disk as memory is far slower than RAM and makes the machine stutter.",
            "Close memory-hungry apps or add RAM.")
    iow = ctx.get("iowait", 0.0)
    if iow >= 20:
        add(75, "med", f"The disk is the bottleneck ({iow:.0f}% of time waiting for disk)",
            "Programs are waiting on the drive instead of computing.",
            "Check the Storage page and Deep info for a nearly full or failing drive.")
    load1 = ctx.get("load1", 0.0)
    if load1 > ncpu * 1.5:
        add(50, "med", f"Many tasks are queued (load {load1:.1f} on {ncpu} threads)",
            "More work is waiting than the CPU can run at once.", "Close background apps.")
    if gt is not None and gt >= 95:
        add(80, "high", f"The GPU is very hot ({gt:.0f}°C)", "The GPU may reduce speed to cool down.",
            "Close GPU-heavy apps and check airflow.")
    R.sort(key=lambda r: -r["score"])
    stats = {
        "CPU use": f"{cpu_total:.0f}%", "Memory used": f"{mem_pct:.0f}%", "Swap used": f"{ctx.get('swap_pct', 0):.0f}%",
        "Disk wait": f"{iow:.0f}%", "CPU temperature": f"{cpu_t:.0f}°C" if cpu_t is not None else "n/a",
        "CPU clock": f"{cur:.0f} MHz" if cur else "n/a", "CPU fan": f"{fan:.0f} RPM" if fan is not None else "n/a",
    }
    return {"headline": R[0]["title"] if R else "Nothing is slowing the laptop down right now.", "reasons": R, "stats": stats}


def gather_context(engine) -> dict:
    """Measure for ~1.5 s and collect everything why_slow() needs."""
    import psutil
    procs = []
    for p in psutil.process_iter(["name"]):
        try:
            p.cpu_percent(None)
            procs.append(p)
        except Exception:
            pass
    tp = psutil.cpu_times_percent(interval=1.5)
    if not (engine._thread and engine._thread.is_alive()):
        engine.poll_once()
    agg: dict[str, list] = {}
    ncpu = psutil.cpu_count() or 1
    for p in procs:
        try:
            name = p.info.get("name") or "?"
            c = p.cpu_percent(None) / ncpu
            m = p.memory_info().rss
        except Exception:
            continue
        a = agg.setdefault(name, [0.0, 0])
        a[0] += c
        a[1] += m
    apps = [(n, v[0], v[1]) for n, v in agg.items()]
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    m = engine.metrics()
    mhz_max = None
    try:
        f = psutil.cpu_freq()
        mhz_max = f.max if f and f.max else None
    except Exception:
        pass
    return {
        "cpu_total": max(0.0, 100.0 - tp.idle), "iowait": getattr(tp, "iowait", 0.0) or 0.0, "ncpu": ncpu,
        "cpu_temp": m.get("cpu_temp"), "gpu_temp": m.get("gpu_temp"), "fan_cpu": m.get("fan_cpu", m.get("fan_any")),
        "cpu_mhz": m.get("cpu_mhz"), "cpu_mhz_max": mhz_max, "mem_pct": vm.percent, "mem_avail": vm.available,
        "swap_pct": sw.percent, "swap_total": sw.total, "load1": os.getloadavg()[0], "apps": apps,
    }


# ------------------------------------------------------------------ findings from history
def trend_findings(rows: list[dict], now: float | None = None, batt_health: float | None = None) -> list[dict]:
    """rows: telemetry_samples dicts (ts, cpu_pct, max_temp_c, fan_rpm, mem_pct, throttled), any order."""
    now = now or time.time()
    rows = sorted(rows, key=lambda r: r["ts"])
    F: list[dict] = []

    def add(sev, title, detail, fix=""):
        F.append({"severity": sev, "title": title, "detail": detail, "fix": fix})

    # sample spacing (seconds) so "minutes above X" is right whatever the logging interval is
    gaps = [b["ts"] - a["ts"] for a, b in zip(rows, rows[1:]) if 0 < b["ts"] - a["ts"] < 300]
    dt = statistics.median(gaps) if gaps else 30.0

    # 1. idle temperature creep: median temperature while the CPU is nearly idle, per day
    by_day: dict[str, list[float]] = {}
    for r in rows:
        if r.get("max_temp_c") is not None and r.get("cpu_pct") is not None and r["cpu_pct"] < 15:
            by_day.setdefault(time.strftime("%Y-%m-%d", time.localtime(r["ts"])), []).append(r["max_temp_c"])
    days = [(d, statistics.median(v)) for d, v in sorted(by_day.items()) if len(v) >= 20]
    if len(days) >= 7:
        first = statistics.mean(v for _, v in days[:3])
        last = statistics.mean(v for _, v in days[-3:])
        if last - first >= 5:
            add("med" if last - first < 10 else "high", f"Idle CPU temperature is up {last - first:.0f}°C since {days[0][0]}",
                f"From {first:.0f}°C to {last:.0f}°C while the laptop is doing almost nothing. This is the classic sign of "
                "dust in the fans or dried-out thermal paste.", "Clean the fans and vents; repaste if it is over 3-4 years old.")

    # 3. fan stopped while hot
    fan0 = [r for r in rows if r["ts"] >= now - 14 * 86400 and r.get("fan_rpm") == 0 and (r.get("max_temp_c") or 0) >= 75]
    if len(fan0) >= 3:
        add("high", f"All fans reported 0 RPM while the machine was above 75°C ({len(fan0)} samples)",
            "A fan that does not spin when the hardware is hot usually means a failing, blocked or unreported fan.",
            "Test with the Stress lab and listen for the fan; replace it if it never speeds up.")

    # 2. long hot periods (14 days)
    hot_min = sum(dt for r in rows if r["ts"] >= now - 14 * 86400 and (r.get("max_temp_c") or 0) >= 85) / 60.0
    if hot_min >= 30:
        add("med" if hot_min < 180 else "high", f"The hardware spent {hot_min:.0f} minutes above 85°C in the last 14 days",
            "Long hot periods wear out thermal paste, fans and the battery faster.", "Run the Stress lab to get a cooling score.")

    # 4. throttling
    thr = sum(1 for r in rows if r["ts"] >= now - 86400 and r.get("throttled"))
    if thr:
        add("med", f"The CPU was throttling in {thr} samples (~{thr * dt / 60:.0f} min) in the last 24 hours",
            "It slowed itself down to avoid overheating.", "Improve cooling; see the Stress lab cooling score.")

    # 5. memory pressure (7 days)
    wk = [r for r in rows if r["ts"] >= now - 7 * 86400 and r.get("mem_pct") is not None]
    if len(wk) >= 50:
        pct = 100.0 * sum(1 for r in wk if r["mem_pct"] > 90) / len(wk)
        if pct >= 15:
            add("med", f"Memory was above 90% for {pct:.0f}% of the last week",
                "The laptop regularly runs out of RAM, which causes slowdowns.", "Add RAM or close heavy apps.")

    # 6. hottest moment in 24 h
    d24 = [r for r in rows if r["ts"] >= now - 86400 and r.get("max_temp_c") is not None]
    if d24:
        w = max(d24, key=lambda r: r["max_temp_c"])
        if w["max_temp_c"] >= 85:
            add("low", f"Hottest moment in the last 24 h: {w['max_temp_c']:.0f}°C at {time.strftime('%a %H:%M', time.localtime(w['ts']))}",
                f"CPU load was {w.get('cpu_pct') or 0:.0f}% at that moment.", "")

    # 7. battery
    if batt_health is not None and batt_health < 60:
        add("high", f"Battery is worn out ({batt_health:.0f}% of original capacity)",
            "It holds only a fraction of its design charge.", "Replace the battery.")

    if not F:
        add("ok", "Nothing worrying in the history",
            "Keep the tracker running — the more history it has, the better these insights get.")
    F.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    return F


def load_history(days: float = 30.0) -> list[dict]:
    import tracker as T
    cols = ("ts", "cpu_pct", "max_temp_c", "fan_rpm", "mem_pct", "throttled")
    try:
        with T.db() as c:
            return [dict(zip(cols, r)) for r in c.execute(
                f"SELECT {','.join(cols)} FROM telemetry_samples WHERE ts>=? ORDER BY ts", (time.time() - days * 86400,))]
    except Exception:
        return []
