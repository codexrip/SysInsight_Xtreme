# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Full-system SysInsight Extreme HTML report (Technical, Customer-Facing & Before/After)."""
from __future__ import annotations

import html
import time
from pathlib import Path

from version import VERSION
import architecture as A
import collectors as C
import diagnostics as D
import health_engine as H
import security_audit as SA
import tracker as T

LEVEL_COL = {
    "CRITICAL": "#ff4757",
    "POOR": "#ff6b81",
    "HIGH": "#ff5d73",
    "high": "#ff5d73",
    "WARNING": "#ffb84d",
    "MEDIUM": "#ffb84d",
    "med": "#ffb84d",
    "FAIR": "#ffd166",
    "LOW": "#5cc8ff",
    "low": "#5cc8ff",
    "GOOD": "#3ddc97",
    "EXCELLENT": "#2ed573",
    "ok": "#3ddc97",
    "INFORMATIONAL": "#8a92a8",
    "info": "#8a92a8",
    "UNKNOWN": "#9aa3b8",
}


def _e(x) -> str:
    return html.escape("" if x is None else str(x))


def _kv(d: dict) -> str:
    if not d:
        return "<p class='muted'>No data available.</p>"
    return "<table class='kv'>" + "".join(f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in d.items()) + "</table>"


def _table(headers: list[str], rows: list, levels: list | None = None) -> str:
    if not rows:
        return "<p class='muted'>Nothing found.</p>"
    out = "<table><thead><tr>" + "".join(f"<th>{_e(h)}</th>" for h in headers) + "</tr></thead><tbody>"
    for i, r in enumerate(rows):
        lv = levels[i] if levels and i < len(levels) else None
        style = f" style='color:{LEVEL_COL[lv]}'" if lv in LEVEL_COL else ""
        cells = [_e(c[0] if isinstance(c, tuple) else c) for c in r]
        out += f"<tr{style}>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>"
    return out + "</tbody></table>"


def _status_badge(status: str) -> str:
    col = LEVEL_COL.get(status, "#8a92a8")
    return f"<span class='pill' style='background:{col}22;color:{col}'>{_e(status)}</span>"


def _before_after_section(health_rep: dict) -> tuple[str, str]:
    hist = T.query_health_history_list(20)
    baseline = hist[-1] if len(hist) >= 2 else None
    if not baseline:
        return ("Before / After Comparison", "<p class='muted'>Only one baseline snapshot recorded so far. Run subsequent scans after repairs/maintenance to generate Before/After comparisons.</p>")

    b_date = time.strftime("%Y-%m-%d %H:%M", time.localtime(baseline["ts"]))
    rows = [[
        "Overall PC Health",
        f"{baseline.get('overall_health', 'N/A')}/100",
        f"{health_rep['overall_health']}/100",
        f"{health_rep['overall_health'] - (baseline.get('overall_health') or 0):+.1f} pts",
    ], [
        "Overall Performance",
        f"{baseline.get('overall_perf', 'N/A')}/100",
        f"{health_rep['overall_performance']}/100",
        f"{health_rep['overall_performance'] - (baseline.get('overall_perf') or 0):+.1f} pts",
    ]]
    b_comps = baseline.get("components", {})
    for cname, c in health_rep["components"].items():
        old_s = b_comps.get(cname)
        new_s = c.get("score")
        delta = f"{new_s - old_s:+.1f} pts" if (old_s is not None and new_s is not None) else "—"
        rows.append([
            cname,
            f"{old_s:.1f}/100" if old_s is not None else "N/A",
            f"{new_s:.1f}/100" if new_s is not None else "N/A",
            delta,
        ])
    return (f"Before / After Comparison (vs Baseline {b_date})", _table(["Metric / Component", "Baseline (Before)", "Current (After)", "Change"], rows))


def _bench_engine(x: dict) -> str:
    d = x.get("details") or {}
    eng, val = d.get("engine"), d.get("validity")
    if not eng and str(x.get("component", "")).startswith("native_"):
        eng, val = "SysInsight native engine", val or "Valid"
    return f"{eng or 'n/a'} ({val})" if val else f"{eng or 'n/a'}"


def build_sections(lan: bool = False, allow_prompt: bool = False, mode: str = "technical", mask_sensitive: bool = False):
    health_rep = H.evaluate_all(allow_prompt=allow_prompt)
    diag_rep = D.run_diagnostics(allow_prompt=allow_prompt, health=health_rep)
    S: list[tuple[str, str]] = []

    # 1. Final Health & Performance Assessment
    assess = health_rep["assessment"]
    S.append(("Final Health & Performance Assessment", _kv({
        "Report Mode": mode.capitalize(),
        "Overall PC Health": f"{health_rep['overall_health']}/100 ({health_rep['overall_status']}) · {health_rep['confidence_label']} ({health_rep['coverage_pct']:.0f}% coverage)",
        "Overall PC Performance": f"{health_rep['overall_performance']}/100 ({health_rep['performance_status']})",
        "Overall Assessment": assess["is_healthy"],
        "Important Problems": "; ".join(assess["important_problems"]),
        "Operating Normally": assess["normal_components"],
        "Needs Attention": assess["attention_components"],
        "Biggest Deductions": " | ".join(assess["biggest_deductions"]),
        "Cooling Physical Evaluation": assess["cooling_physical_assessment"]["condition"] + " — " + assess["cooling_physical_assessment"]["explanation"],
        "Trend Summary": assess["trend_summary"],
        "What To Investigate First": assess["investigate_first"],
        "Recommendations": " | ".join(assess["recommendations"]),
    })))

    # 2. Before / After Repair Comparison
    S.append(_before_after_section(health_rep))

    # 3. 16-Component Weighted Scoring Matrix
    comp_rows, comp_lv = [], []
    for name, c in health_rep["components"].items():
        s_txt = f"{c['score']:.1f}/100" if c["score"] is not None else "N/A"
        reasons = "; ".join(
            f"{chk['metric']}: -{chk['points_deducted']} ({chk['deduction_reason']})"
            for chk in c["checks"] if chk["points_deducted"] > 0
        ) or ("All checks passed" if c["checks"] else "; ".join(c["missing"]))
        if c.get("physical_notes"):
            reasons += f" [Limitation: {c['physical_notes'][:110]}]"
        comp_rows.append([
            name, s_txt, c["status"],
            f"{c['base_weight'] * 100:.0f}%",
            f"{c['effective_weight'] * 100:.1f}%" if c["score"] is not None else "0% (excluded)",
            c["confidence"], reasons,
        ])
        comp_lv.append(c["status"])
    S.append(("16-Component Explainable Health Scoring Matrix", _table(
        ["Component", "Score", "Status", "Base Weight", "Effective Weight", "Confidence", "Reasoning / Missing / Physical Limits"],
        comp_rows, comp_lv,
    )))

    # System, CPU, RAM, GPU, Displays
    sysi = C.system_info(allow_prompt=allow_prompt)
    if mask_sensitive:
        sysi["Service Tag / Serial"] = "[Redacted in customer report]"
        sysi["Users logged in"] = "[Redacted]"
    S.append(("System & Firmware", _kv(sysi)))

    bats = C.battery()
    if bats:
        S.append(("Battery & Power", _table(
            ["Battery", "Status", "Charge", "Health", "Wear", "Cycles", "Design", "Full", "Power"],
            [[b["name"], b["status"], f"{b['capacity']}%" if b["capacity"] is not None else "n/a",
              f"{b['health']:.1f}% ({C.battery_verdict(b)})" if b["health"] else "n/a",
              f"{b['wear']:.1f}%" if b["wear"] is not None else "n/a",
              b["cycles"] if b["cycles"] is not None else "n/a",
              f"{b['design']:.1f} {b['unit']}" if b["design"] else "n/a",
              f"{b['full']:.1f} {b['unit']}" if b["full"] else "n/a",
              f"{b['power_w']:.1f} W" if b["power_w"] else "n/a"] for b in bats],
        )))

    smart = C.smart_details(allow_prompt=allow_prompt)
    S.append(("Physical Drives & SMART", _table(
        ["Disk", "Model", "Size", "Type", "SMART Passed", "Temp °C", "Hours", "Wear %", "Reallocated", "Note"],
        [[s["disk"], s["model"], s["size"], s["kind"],
          ("PASSED" if s["smart_passed"] is True else "FAILED" if s["smart_passed"] is False else "Unknown"),
          s["temp_c"] if s["temp_c"] is not None else "-",
          s["power_on_hours"] if s["power_on_hours"] is not None else "-",
          f"{s['wear_pct']}%" if s["wear_pct"] is not None else "-",
          s["reallocated"] if s["reallocated"] is not None else "-",
          s["note"]] for s in smart],
        ["CRITICAL" if s["smart_passed"] is False else None for s in smart],
    )))

    benches = T.query_benchmarks(20)
    if benches:
        S.append(("Recorded Benchmarks", _table(
            ["Timestamp", "Component", "Score", "Unit", "Engine / Validity"],
            [[time.strftime("%Y-%m-%d %H:%M", time.localtime(x["ts"])), x["component"], f"{x['score']:.2f}", x["unit"],
              _bench_engine(x)] for x in benches],
        )))

    sec_res = SA.run_security_audit(allow_prompt=allow_prompt)
    findings = sec_res["findings"]

    # Concise Customer-Facing report stops after high-signal executive sections + diagnostics
    if mode == "customer":
        S.append(("Firewall & Key Diagnostics", _kv({"Firewall Summary": sec_res["firewall"]["summary"]}) + _table(
            ["Category", "Severity", "Finding", "Recommendation"],
            [[x["category"], x["severity"], x["title"], x["recommendation"]] for x in diag_rep["diagnostics"][:12]],
            [x["severity"] for x in diag_rep["diagnostics"][:12]],
        )))
        return health_rep, findings, S

    # Detailed Technical sections continue below
    S.append(("CPU & Memory Details", _kv(C.cpu_info())))
    ram = C.ram_modules(allow_prompt=allow_prompt)
    if ram["available"] and ram["slots"]:
        S.append(("Physical RAM DIMMs", _kv({"ECC": ram["ecc"], "Channel Hint": ram["channels_hint"]}) + _table(
            ["Locator", "Size", "Type", "Rated Speed", "Configured Speed", "Manufacturer", "Part Number"],
            [[s["locator"], s["size"], s["type"], s.get("rated_speed", s["speed"]), s["speed"], s["manufacturer"], s["part_number"]] for s in ram["slots"]],
        )))
    gpus = C.gpu_static()
    S.append(("Graphics Adapters (Integrated vs Discrete)", _table(
        ["Role", "Slot", "Vendor", "Device", "Driver", "Power State", "PCIe Link", "Max Link"],
        [[g["Role"], g["Slot"], g["Vendor"], g["Device"], g["Driver"], g["PowerState"], g["PCIeLink"], g["MaxPCIeLink"]] for g in gpus],
    )))
    disp = C.displays()
    S.append(("Displays & EDID", _table(
        ["Connector", "Driver", "Manufacturer", "Model", "Resolution", "Refresh (Hz)", "BPC", "DPMS"],
        [[d["connector"], d["gpu_driver"], d["manufacturer"], d["model"], d["resolution"], d["refresh_hz"] or "-", d["bpc"] or "-", d["dpms"]] for d in disp],
    ) + "<p class='muted'>Note: Physical dead pixels / backlight bleed cannot be detected by software.</p>"))

    micro = A.cpu_microarchitecture()
    caches = A.cache_hierarchy()
    alu = A.alu_and_execution_units()
    S.append(("CPU Microarchitecture, ALU/FPU/BIU & Cache", _kv({
        "Vendor / Model": f"{micro['vendor']} · {micro['model_name']} (Microcode {micro['microcode']})",
        "Microarchitecture": micro["microarchitecture"],
        "Hybrid Topology": micro["hybrid_topology"],
        **alu["alu_fpu_biu"],
    }) + _table(
        ["Level", "Size", "Line Size", "Associativity", "Sets", "Shared CPUs", "Write Policy"],
        [[c["level"], c["size"], c["line_size"], c["associativity"], c["sets"], c["shared_cpus"], c["write_policy"]] for c in caches],
    )))

    pcie = A.pcie_topology()
    S.append(("PCIe Topology", _table(
        ["BDF", "Class", "Device", "Driver", "Power", "Current Link", "Max Link", "Status"],
        [[p["bdf"], p["class"], p["device"], p["driver"], p["power_state"], p["current_link"], p["max_link"], p["bottleneck_warning"]] for p in pcie],
    )))

    temps, fans = C.sensors_with_history(24.0)
    S.append(("Temperatures (24h Min/Avg/Max)", _table(
        ["Chip", "Sensor", "Current °C", "Min", "Avg", "Max", "High", "Crit", "Status"],
        [[t["chip"], t["label"], f"{t['current']:.1f}", f"{t['min']:.1f}", f"{t['avg']:.1f}", f"{t['max']:.1f}", t["high"] or "-", t["critical"] or "-", t["status"]] for t in temps],
        [t["status"] for t in temps],
    )))
    S.append(("Fans", _table(["Chip", "Fan", "RPM"], [[f["chip"], f["label"], f"{f['rpm']:.0f}"] for f in fans])))

    d = C.disks()
    S.append(("Mounted Partitions", _table(
        ["Mount", "Device", "Type", "Total", "Used", "Free", "Use %", "Inodes %"],
        [[x["mount"], x["device"], x["fstype"], C.fmt_bytes(x["total"]), C.fmt_bytes(x["used"]), C.fmt_bytes(x["free"]), f"{x['percent']:.0f}%", f"{x.get('inode_pct', 0):.1f}%"] for x in d],
        ["HIGH" if x["percent"] > 90 else "WARNING" if x["percent"] > 75 else None for x in d],
    )))

    S.append(("Network & Connectivity", _kv(C.net_extra())))
    S.append(("Network Interfaces", _table(["Interface", "State", "Speed", "MTU", "IPv4", "IPv6", "MAC", "RX", "TX"], C.net_interfaces())))
    ports = C.listening()
    S.append(("Open Ports", _table(
        ["Proto", "Port", "Service", "Address", "Exposure", "Process"],
        [[p["proto"], p["port"], p["service"], p["address"], p["scope"], p["process"]] for p in ports],
        [p["level"] for p in ports],
    )))
    if lan:
        r = C.lan_scan(True)
        S.append((f"Authorized LAN Scan ({r.get('network', '')})", _table(
            ["IP", "MAC", "Vendor", "Host", "Open Ports", "Notes"],
            [[x["ip"], x["mac"], x["vendor"], x["host"], x["ports"], x["flags"]] for x in r["devices"]],
            [x["level"] for x in r["devices"]],
        )))

    S.append(("Firewall Audit", _kv({"Summary": sec_res["firewall"]["summary"]}) + _table(
        ["Stack", "Installed", "State", "Policy", "Evidence"],
        [[s["stack"], s["installed"], s["state"], s["policy"], s["evidence"]] for s in sec_res["firewall"]["stacks"]],
    )))

    u = T.summary()
    S.append(("Screen Time (7 Days)", _table(["Day", "Active Screen Time", "Idle Time"], [[day, C.fmt_duration(u["screen"][day]), C.fmt_duration(u.get("idle", {}).get(day, 0))] for day in u["days"]])
              + _table(["Most Used Apps This Week", "Focused"], [[n, C.fmt_duration(s)] for n, s in u["focus_week"][:10]])))

    try:
        import insights_engine as IE
        import sensor_engine as SE
        eng = SE.SensorEngine(0.5)
        eng.poll_once(); time.sleep(0.6); eng.poll_once()
        snap = [x for x in eng.snapshot() if x["unit"] in ("°C", "RPM", "W", "V", "MHz")]
        if snap:
            S.append(("Sensor Snapshot", _table(
                ["Group", "Sensor", "Value", "Unit"], [[x["group"], x["label"], f"{x['cur']:.1f}", x["unit"]] for x in snap])))
        ins = IE.trend_findings(IE.load_history(30), batt_health=eng.metrics().get("batt_health"))
        S.append(("Insights From History", _table(
            ["Severity", "Finding", "Detail", "Suggested action"],
            [[x["severity"], x["title"], x["detail"], x.get("fix", "")] for x in ins],
            [x["severity"] if x["severity"] in ("high", "med", "low") else None for x in ins])))
        latest: dict[str, dict] = {}
        for b in T.query_benchmarks(500):
            if b["component"].startswith("native_") and b["component"] not in latest:
                latest[b["component"]] = b
        if latest:
            S.append(("Native Benchmark (latest run per test)", _table(
                ["Test", "Score", "Unit", "When"],
                [[k.replace("native_", "").replace("_", " "), f"{v['score']:,.2f}", v["unit"],
                  time.strftime("%Y-%m-%d %H:%M", time.localtime(v["ts"]))] for k, v in sorted(latest.items())])))
        runs = [r for r in T.stress_history(20) if r.get("kind") != "disk"]
        if runs:
            S.append(("Stress Lab History", _table(
                ["When", "Test", "Seconds", "Peak CPU", "Cooling score", "Grade", "Verdict"],
                [[time.strftime("%Y-%m-%d %H:%M", time.localtime(r["ts"])), r["kind"], r.get("seconds_run", r["seconds"]),
                  f"{r['max_temp']:.0f} °C" if r.get("max_temp") is not None else "-",
                  r.get("cooling_score", "-"), r.get("grade", "-"), r.get("aborted") or r.get("verdict", "")] for r in runs])))
    except Exception:
        pass

    S.append(("Intelligent Diagnostics Synthesis", _table(
        ["Category", "Severity", "Finding", "Explanation", "Recommendation"],
        [[x["category"], x["severity"], x["title"], x["explanation"], x["recommendation"]] for x in diag_rep["diagnostics"]],
        [x["severity"] for x in diag_rep["diagnostics"]],
    )))

    return health_rep, findings, S


CSS = """
:root{--bg:#0d0f16;--panel:#151823;--p2:#1b1f2e;--bd:#262b3d;--tx:#e8ebf5;--mu:#8a92a8;--ac:#6c8cff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.5 Inter,Ubuntu,'Segoe UI',sans-serif}
header{padding:36px 6vw 24px;background:linear-gradient(135deg,#1b2145,#0d0f16)}
h1{margin:0;font-size:30px}h2{margin:0 0 12px;font-size:18px}.muted{color:var(--mu)}
main{padding:12px 6vw 60px;display:grid;gap:18px}
section{background:var(--panel);border:1px solid var(--bd);border-radius:16px;padding:20px;overflow:auto}
table{width:100%;border-collapse:collapse;font-size:13px}th{color:var(--mu);text-align:left;font-weight:600;padding:7px 10px;border-bottom:1px solid var(--bd)}
td{padding:6px 10px;border-bottom:1px solid #1d2232;vertical-align:top;word-break:break-word}
table.kv th{width:250px}pre{white-space:pre-wrap;background:var(--p2);padding:12px;border-radius:10px;font-size:12px}
.badges{display:flex;flex-wrap:wrap;gap:12px;margin-top:16px}
.score{display:inline-block;padding:10px 20px;border-radius:999px;font-weight:700;font-size:18px}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;margin-right:8px}
.f{padding:10px 0;border-bottom:1px solid #1d2232}.f small{display:block;color:var(--mu)}
nav{display:flex;flex-wrap:wrap;gap:8px;margin-top:18px}nav a{color:var(--ac);text-decoration:none;background:rgba(108,140,255,.12);padding:4px 12px;border-radius:999px;font-size:12px}
@media print{body{background:#fff;color:#000}section{break-inside:avoid;border:1px solid #ccc}header{background:#eee}}
"""


def render(health_rep: dict, findings: list[dict], sections: list[tuple[str, str]]) -> str:
    h_score = health_rep["overall_health"]
    p_score = health_rep["overall_performance"]
    h_col = LEVEL_COL.get(health_rep["overall_status"], "#3ddc97")
    p_col = LEVEL_COL.get(health_rep["performance_status"], "#5cc8ff")
    nav = "".join(f"<a href='#s{i}'>{_e(t)}</a>" for i, (t, _) in enumerate(sections))
    fhtml = "".join(
        f"<div class='f'>{_status_badge(f['severity'])}<b>{_e(f['title'])}</b> "
        f"<span class='pill'>{_e(f.get('confirmed_status', 'Confirmed'))}</span>"
        f"<small>{_e(f['detail'])}"
        + (f" · Evidence: {_e(f['evidence'])}" if f.get("evidence") else "")
        + (f" · Method: {_e(f['detection_method'])}" if f.get("detection_method") else "")
        + "</small></div>"
        for f in findings
    )
    secs = "".join(f"<section id='s{i}'><h2>{_e(t)}</h2>{b}</section>" for i, (t, b) in enumerate(sections))
    host = C.system_info().get("Hostname", "localhost")
    return (
        f"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>SysInsight Extreme v{VERSION} Report — {_e(host)}</title><style>{CSS}</style></head><body>"
        f"<header><h1>◉ SysInsight Extreme v{VERSION} Report</h1><div class='muted'>{_e(host)} · {time.strftime('%Y-%m-%d %H:%M')} · "
        f"{_e(health_rep['confidence_label'])}</div>"
        f"<div class='badges'>"
        f"<div class='score' style='background:{h_col}22;color:{h_col}'>Overall PC Health: {h_score}/100 ({_e(health_rep['overall_status'])})</div>"
        f"<div class='score' style='background:{p_col}22;color:{p_col}'>Overall Performance: {p_score}/100 ({_e(health_rep['performance_status'])})</div>"
        f"</div><nav>{nav}</nav></header>"
        f"<main><section><h2>Security & System Findings</h2>{fhtml}</section>{secs}</main></body></html>"
    )


import getpass as _getpass
import os
import re
import socket as _socket

_SENSITIVE_LABELS = ("serial", "uuid", "service tag", "wwn", "ssid", "wi-fi network", "machine id", "asset tag", "product key")
_RE_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_RE_IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f:]{2,45}(?![\w:])")


def _is_sensitive(label: str) -> bool:
    return any(w in label.lower() for w in _SENSITIVE_LABELS)


def redact(page: str, extra=()) -> str:
    """Strip identifying data from a finished HTML report before it is shared (customer mode)."""
    page = re.sub(r"(<tr><th>)([^<]*)(</th><td>)([^<]*)(</td></tr>)",
                  lambda m: m.group(0) if not _is_sensitive(m.group(2))
                  else m.group(1) + m.group(2) + m.group(3) + "[redacted]" + m.group(5), page)

    def table(m):
        t = m.group(0)
        head, sep, body = t.partition("</thead>")
        if not sep:
            return t
        bad = {i for i, h in enumerate(re.findall(r"<th>([^<]*)</th>", head)) if _is_sensitive(h)}
        if not bad:
            return t

        def row(rm):
            cells = rm.group(2).split("</td>")
            for i in bad:
                if i < len(cells) - 1:
                    cells[i] = re.sub(r"<td>.*$", "<td>[redacted]", cells[i], flags=re.S)
            return rm.group(1) + "</td>".join(cells) + rm.group(3)
        return head + sep + re.sub(r"(<tr[^>]*>)(.*?)(</tr>)", row, body, flags=re.S)
    page = re.sub(r"<table[^>]*>.*?</table>", table, page, flags=re.S)

    page = _RE_MAC.sub("xx:xx:xx:xx:xx:xx", page)
    page = _RE_IPV4.sub(lambda m: m.group(0) if m.group(0) in ("127.0.0.1", "0.0.0.0") else "x.x.x.x", page)
    def _v6(m):
        s = m.group(0)
        if s == "::1" or s.count(":") < 2 or not re.search(r"[0-9A-Fa-f]", s):
            return s
        if "::" in s or s.count(":") >= 5:      # real IPv6 forms; plain times like 12:30:45 have only two colons
            return "[ipv6 redacted]"
        return s
    page = _RE_IPV6.sub(_v6, page)
    names = {_socket.gethostname(), _socket.gethostname().split(".")[0], os.environ.get("USER"),
             os.environ.get("SUDO_USER"), os.environ.get("SYSINSIGHT_USER")}
    try:
        names.add(_getpass.getuser())
    except Exception:
        pass
    # whole-word only, and never the generic "root"/"localhost" (they identify nobody and would corrupt CSS like :root)
    for n in sorted((n for n in names if n and n.lower() not in ("root", "localhost", "ubuntu", "user")), key=len, reverse=True):
        page = re.sub(r"(?<![\w.-])" + re.escape(html.escape(n)) + r"(?![\w-])", "[redacted]", page, flags=re.I)
    for s in extra:
        if s and len(str(s)) >= 4 and str(s).lower() not in ("n/a", "unknown", "not specified"):
            page = page.replace(html.escape(str(s)), "[redacted]")
    return page


def generate(
    path: str | None = None,
    lan: bool = False,
    allow_prompt: bool = False,
    mode: str = "technical",
    mask_sensitive: bool = False,
) -> str:
    health_rep, findings, sections = build_sections(lan=lan, allow_prompt=allow_prompt, mode=mode, mask_sensitive=mask_sensitive)
    if not path:
        d = T.USER_HOME / "SysInsight-Reports"
        d.mkdir(parents=True, exist_ok=True)
        T.ensure_user_owned(d)
        path = str(d / f"report-{mode}-{time.strftime('%Y%m%d-%H%M')}.html")
    page = render(health_rep, findings, sections)
    if mask_sensitive:
        page = redact(page)
    Path(path).write_text(page, encoding="utf-8")
    T.ensure_user_owned(path)
    return path
