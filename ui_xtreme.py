# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Extreme pages: Sensor Monitor (HWiNFO-style), Stress Lab, Insights.

Imported lazily by ui.MainWindow so it can reuse the existing widgets and theme.
"""
from __future__ import annotations

import html
import os
import shutil
import time

from PyQt6.QtCore import QRectF, Qt, QTimer
from PyQt6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import (
    QComboBox, QFrame, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

import insights_engine as IE
import sensor_engine as SE
import stress_lab as S
import tracker as T
from ui import (
    AMBER, BLUE, GREEN, INSET, KV, MUTED, ORANGE, PURPLE, RED, SUBTLE, TEXT, BORDER,
    Card, Page, Ring, Table, TrendChart, framed, scroll_wrap,
)

SEV_COLOR = {"high": RED, "med": AMBER, "low": BLUE, "info": SUBTLE, "ok": GREEN}
PALETTE = [BLUE, ORANGE, GREEN, PURPLE, AMBER, "#F472B6", "#2DD4BF", "#A3E635"]
DECIMALS = {"°C": 1, "RPM": 0, "V": 3, "A": 3, "W": 2, "MHz": 0, "%": 1, "MB": 0, "MB/s": 2, "KB/s": 1, "": 2}


def fmt(v: float, unit: str) -> str:
    d = DECIMALS.get(unit, 2)
    if unit == "" and abs(v - round(v)) < 1e-9:
        d = 0
    return f"{v:,.{d}f}"


# --------------------------------------------------------------------------- graph
class SensorGraph(QWidget):
    """Multi-sensor time graph. Each series is scaled to its own range so °C, RPM and % can share one view."""

    def __init__(self):
        super().__init__()
        self.series: list[tuple[str, str, list[tuple[float, float]], str]] = []
        self.setMinimumHeight(200)

    def set_series(self, series):
        self.series = series
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        p.fillRect(QRectF(0, 0, w, h), QColor(INSET))
        p.setPen(QColor(MUTED))
        if not self.series or all(len(s[2]) < 2 for s in self.series):
            p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, "Tick the boxes next to sensors to graph them live")
            return
        pl, pr, pt, pb = 12.0, 190.0, 10.0, 18.0
        gw, gh = max(30.0, w - pl - pr), max(30.0, h - pt - pb)
        p.setPen(QPen(QColor(BORDER), 1))
        for i in range(5):
            y = pt + gh * i / 4
            p.drawLine(int(pl), int(y), int(pl + gw), int(y))
        t1 = max(pts[-1][0] for _, _, pts, _ in self.series if pts)
        t0 = t1 - max(30.0, max(pts[-1][0] - pts[0][0] for _, _, pts, _ in self.series if pts))
        mono = QFont(self.font())
        mono.setPointSizeF(8.5)
        p.setFont(mono)
        for i, (label, color, pts, unit) in enumerate(self.series):
            if len(pts) < 2:
                continue
            vals = [v for _, v in pts]
            lo, hi = min(vals), max(vals)
            if hi - lo < max(abs(hi), 1.0) * 0.01:      # flat line: centre it instead of sinking to the bottom
                span = max(abs(hi), 1.0) * 0.2
                lo = lo - span / 2
            else:
                span = hi - lo
                lo -= span * 0.1
                span *= 1.2
            path = QPainterPath()
            for j, (t, v) in enumerate(pts):
                x = pl + (t - t0) / (t1 - t0) * gw
                y = pt + gh - (v - lo) / span * gh
                path.moveTo(x, y) if j == 0 else path.lineTo(x, y)
            p.setPen(QPen(QColor(color), 1.8))
            p.drawPath(path)
            ly = pt + 6 + i * 16
            p.setPen(QColor(color))
            p.drawText(QRectF(pl + gw + 10, ly - 8, pr - 12, 16), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                       f"{label[:16]:<16} {fmt(vals[-1], unit)}")
        p.setPen(QColor(SUBTLE))
        p.drawText(QRectF(pl, h - pb, gw, pb), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                   f"last {int(t1 - t0)} s · each line has its own scale")


# --------------------------------------------------------------------------- Sensor Monitor
class SensorMonitorPage(Page):
    title, icon, ttl = "Sensor Monitor", "📡", 10 ** 9

    def __init__(self, win):
        super().__init__(win)
        self.eng = SE.shared()
        self.items: dict[str, QTreeWidgetItem] = {}
        self.groups: dict[str, QTreeWidgetItem] = {}
        self.picked: list[str] = []
        self.interval = QComboBox()
        for label, v in (("0.5 s", 0.5), ("1 s", 1.0), ("2 s", 2.0), ("5 s", 5.0)):
            self.interval.addItem(label, v)
        self.interval.setCurrentIndex(1)
        self.interval.currentIndexChanged.connect(lambda: self.eng.set_interval(self.interval.currentData()))
        self.pause_btn = self.button("⏸  Pause", self.toggle_pause)
        self.rec_btn = self.button("●  Record CSV", self.toggle_csv)
        self.head("Sensor Monitor", "Every sensor this laptop exposes, live — current, minimum, maximum and average since start",
                  self.pause_btn, self.button("Reset min / max", self.eng.reset_minmax), self.rec_btn)
        row = QHBoxLayout()
        row.setSpacing(10)
        lab = QLabel("Update every")
        lab.setObjectName("muted")
        row.addWidget(lab)
        row.addWidget(self.interval)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter sensors (e.g. fan, core, battery)…")
        self.filter.textChanged.connect(self._apply_filter)
        row.addWidget(self.filter, 1)
        self.count = QLabel("")
        self.count.setObjectName("mono_muted")
        row.addWidget(self.count)
        self.outer.addLayout(row)
        self.note = QLabel("")
        self.note.setObjectName("muted")
        self.note.setWordWrap(True)
        self.outer.addWidget(self.note)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(5)
        self.tree.setHeaderLabels(["Sensor", "Current", "Minimum", "Maximum", "Average"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setIndentation(14)
        hdr = self.tree.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.tree.setColumnWidth(0, 360)
        for c in range(1, 5):
            hdr.setSectionResizeMode(c, QHeaderView.ResizeMode.Stretch)
        self.tree.itemChanged.connect(self._picked_changed)
        self.outer.addWidget(self.tree, 3)
        self.graph = SensorGraph()
        self.outer.addWidget(framed(self.graph), 2)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_view)

    # visible-only updates keep the idle cost near zero
    def showEvent(self, e):
        super().showEvent(e)
        self.update_view()
        self.timer.start(1000)

    def hideEvent(self, e):
        super().hideEvent(e)
        self.timer.stop()

    def toggle_pause(self):
        self.eng.paused = not self.eng.paused
        self.pause_btn.setText("▶  Resume" if self.eng.paused else "⏸  Pause")

    def toggle_csv(self):
        if self.eng.csv_active:
            self.eng.csv_stop()
            self.rec_btn.setText("●  Record CSV")
            return
        d = os.path.join(os.path.expanduser("~"), "SysInsight-Reports")
        path = os.path.join(d, time.strftime("sensors-%Y%m%d-%H%M%S.csv"))
        self.eng.csv_start(path)
        self.rec_btn.setText("■  Stop recording")
        self.win.status.setText(f"Recording every sensor to {path}")

    def _picked_changed(self, item, col):
        if col == 0:
            self.picked = [k for k, it in self.items.items() if it.checkState(0) == Qt.CheckState.Checked]
            self.picked = self.picked[:8]
            self._graph()

    def _apply_filter(self, text):
        t = text.strip().lower()
        for g in self.groups.values():
            vis = 0
            for i in range(g.childCount()):
                c = g.child(i)
                hide = bool(t) and t not in (g.text(0) + " " + c.text(0)).lower()
                c.setHidden(hide)
                vis += not hide
            g.setHidden(vis == 0)

    def _color_for(self, s):
        v, u = s["cur"], s["unit"]
        if u == "°C":
            return RED if v >= 90 else AMBER if v >= 80 else None
        if s["role"] and isinstance(s["role"], tuple) and s["role"][0].startswith("fan") and v == 0:
            return MUTED
        return None

    def update_view(self):
        snap = self.eng.snapshot()
        self.tree.setUpdatesEnabled(False)
        self.tree.blockSignals(True)
        try:
            for s in snap:
                it = self.items.get(s["key"])
                if it is None:
                    g = self.groups.get(s["group"])
                    if g is None:
                        g = QTreeWidgetItem([s["group"]])
                        f = g.font(0)
                        f.setBold(True)
                        g.setFont(0, f)
                        g.setForeground(0, QColor(SUBTLE))
                        g.setFlags(Qt.ItemFlag.ItemIsEnabled)
                        self.tree.addTopLevelItem(g)
                        g.setExpanded(True)
                        self.groups[s["group"]] = g
                    it = QTreeWidgetItem([s["label"] + (f"  [{s['unit']}]" if s["unit"] else "")])
                    it.setFlags(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsSelectable)
                    it.setCheckState(0, Qt.CheckState.Unchecked)
                    g.addChild(it)
                    self.items[s["key"]] = it
                u = s["unit"]
                for c, k in enumerate(("cur", "min", "max", "avg"), start=1):
                    it.setText(c, fmt(s[k], u))
                col = QColor(self._color_for(s) or TEXT)
                it.setForeground(1, col)
                it.setForeground(0, QColor(MUTED if s["stale"] else TEXT))
        finally:
            self.tree.blockSignals(False)
            self.tree.setUpdatesEnabled(True)
        self.count.setText(f"{len(snap)} sensors · {self.eng.polls} polls")
        notes = list(self.eng.issues.values())
        self.note.setText(("ℹ  " + "   ·   ".join(notes)) if notes else "")
        self.note.setVisible(bool(notes))
        self._graph()

    def _graph(self):
        ser = []
        for i, k in enumerate(self.picked):
            it = self.items.get(k)
            if it is None:
                continue
            m = next((s for s in self.eng.snapshot() if s["key"] == k), None)
            unit = m["unit"] if m else ""
            ser.append((it.text(0).split("  [")[0], PALETTE[i % len(PALETTE)], self.eng.history(k, 300), unit))
        self.graph.set_series(ser)


# --------------------------------------------------------------------------- Stress Lab
class StressLabPage(Page):
    title, icon, ttl = "Stress Lab", "🔥", 10 ** 9
    KINDS = [("CPU only", "cpu"), ("CPU + RAM + GPU (full load)", "full"), ("RAM only (memory test)", "ram")]
    DURS = [("10 seconds (quick check)", 10), ("1 minute", 60), ("3 minutes", 180), ("5 minutes", 300), ("10 minutes", 600)]
    LIMITS = [("90 °C (cautious)", 90), ("95 °C (default)", 95), ("98 °C (maximum)", 98)]
    KIND_NAMES = {"cpu": "CPU", "full": "Full load", "ram": "RAM", "disk": "Disk speed"}

    def __init__(self, win):
        super().__init__(win)
        self.run = None
        self.kind, self.dur, self.lim = QComboBox(), QComboBox(), QComboBox()
        for box, items, idx in ((self.kind, self.KINDS, 0), (self.dur, self.DURS, 2), (self.lim, self.LIMITS, 1)):
            for label, v in items:
                box.addItem(label, v)
            box.setCurrentIndex(idx)
        self.go = self.button("▶  Start stress test", self.start, primary=True)
        self.stop_btn = self.button("■  Stop", self.stop)
        self.stop_btn.setEnabled(False)
        self.disk_btn = self.button("Disk speed test", self.run_disk)
        self.head("Stress Lab", "Push the hardware to its limit, then get a cooling score, stability result and clock-speed check",
                  self.disk_btn)
        ctl = QHBoxLayout()
        ctl.setSpacing(10)
        for lab, w in (("Test", self.kind), ("Length", self.dur), ("Safety limit", self.lim)):
            l = QLabel(lab)
            l.setObjectName("muted")
            ctl.addWidget(l)
            ctl.addWidget(w)
        ctl.addSpacing(10)
        ctl.addWidget(self.go)
        ctl.addWidget(self.stop_btn)
        ctl.addStretch(1)
        self.outer.addLayout(ctl)
        self.info = QLabel("")
        self.info.setObjectName("muted")
        self.info.setWordWrap(True)
        self.outer.addWidget(self.info)
        body = QWidget()
        v = QVBoxLayout(body)
        v.setContentsMargins(0, 0, 8, 0)
        v.setSpacing(14)
        cards = QHBoxLayout()
        self.c_state, self.c_cpu, self.c_gpu = Card("Progress"), Card("CPU temperature"), Card("GPU temperature")
        self.c_clock, self.c_fan = Card("CPU clock"), Card("CPU fan")
        for c in (self.c_state, self.c_cpu, self.c_gpu, self.c_clock, self.c_fan):
            cards.addWidget(c)
        v.addLayout(cards)
        self.chart_t = TrendChart("Temperature during the test (°C)")
        self.chart_c = TrendChart("CPU clock kept (% of starting speed)")
        v.addWidget(framed(self.chart_t))
        v.addWidget(framed(self.chart_c))
        self.res = QFrame()
        self.res.setObjectName("card")
        rl = QHBoxLayout(self.res)
        rl.setContentsMargins(20, 16, 20, 16)
        rl.setSpacing(20)
        self.badge = Ring("Cooling score", invert=True)
        rl.addWidget(self.badge)
        rc = QVBoxLayout()
        self.r_title = QLabel("")
        self.r_title.setObjectName("big")
        self.r_title.setWordWrap(True)
        self.r_verdict = QLabel("")
        self.r_verdict.setWordWrap(True)
        self.r_kv = KV()
        self.r_kv.setMinimumHeight(250)
        for w in (self.r_title, self.r_verdict, self.r_kv):
            rc.addWidget(w)
        rl.addLayout(rc, 1)
        self.res.setVisible(False)
        v.addWidget(self.res)
        hl = QLabel("Previous tests (compare before and after cleaning your fans)")
        hl.setObjectName("big")
        v.addWidget(hl)
        self.hist = Table(["When", "Test", "Length", "Peak CPU", "Cooling score", "Grade", "Result"], search=False,
                          widths=[150, 110, 80, 90, 110, 70, 0])
        self.hist.setMinimumHeight(260)
        self.hist.t.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        v.addWidget(self.hist)
        self.outer.addWidget(scroll_wrap(body), 1)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._poll)

    def refresh(self, done=None):
        def work():
            return {"hist": T.stress_history(30), "ng": bool(shutil.which("stress-ng")), "gl": bool(shutil.which("glmark2"))}

        def apply(r):
            tool = ("stress-ng (heavy, realistic load)" if r["ng"] else
                    "the built-in Python load (lighter than a professional tool — install 'stress-ng' for a harsher test)")
            gpu = "GPU included via glmark2." if r["gl"] else "Install 'glmark2' to include the GPU in the full test."
            if not (self.run and self.run.state == "running"):
                self.info.setText(f"Load generator: {tool}. {gpu}  Keep the charger plugged in — the test stops "
                                  "automatically at the safety limit, if the battery gets low, or when you press Stop.")
            rows, lv = [], []
            for h in r["hist"]:
                when = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["ts"]))
                name = self.KIND_NAMES.get(h["kind"], h["kind"])
                if h["kind"] == "disk":
                    rows.append([when, name, f'{h.get("size_mb", 0)} MB', "-", "-", "-",
                                 f'write {h.get("write_mbs", 0):.0f} MB/s · read {h.get("read_mbs", 0):.0f} MB/s · '
                                 f'{h.get("rand_iops", 0):.0f} IOPS ({h.get("class", "")})'])
                    lv.append(None)
                    continue
                sc = h.get("cooling_score")
                res = (h.get("aborted") and "stopped at safety limit") or (
                    f'{h["mem_errors"]} RAM error(s)' if h.get("mem_errors") else (h.get("verdict") or "")[:70])
                rows.append([(when, h["ts"]), name, f'{h.get("seconds_run", h["seconds"])} s',
                             (f'{h["max_temp"]:.0f} °C', h["max_temp"]) if h.get("max_temp") is not None else "-",
                             (f"{sc:.0f}/100", sc) if sc is not None else "-", h.get("grade", "-"), res])
                lv.append("high" if h.get("aborted") or h.get("mem_errors") else ("ok" if sc and sc >= 80 else "med" if sc and sc < 60 else None))
            self.hist.set_rows(rows, lv)
        self.load(work, apply, done)

    def start(self):
        if self.run and self.run.state == "running":
            return
        run = S.StressRun(self.kind.currentData(), self.dur.currentData(), self.lim.currentData())
        if not run.start():
            self.info.setText("⚠  " + run.reason)
            return
        self.run = run
        self.go.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.res.setVisible(False)
        self.info.setText(f"Running with {run.tool}. Safety limit {run.abort_temp:.0f} °C. You can keep using the laptop.")
        self.timer.start(1000)
        self._poll()

    def stop(self):
        if self.run:
            self.run.stop()
            self.info.setText("Stopping…")

    def stop_all(self):
        """Called when the window closes: never leave burner processes behind."""
        self.timer.stop()
        if self.run and self.run.state == "running":
            self.run.stop()
            self.run.join(6)

    def _poll(self):
        r = self.run
        if not r:
            return
        smp = list(r.samples)
        if smp:
            last = smp[-1]
            el = (time.time() if r.state == "running" else last["ts"]) - r.t0
            temps = [s["cpu_temp"] for s in smp if "cpu_temp" in s]
            self.c_state.set(f"{min(el, r.seconds):.0f} / {r.seconds} s", "running…" if r.state == "running" else r.state)
            self.c_cpu.set(f"{last['cpu_temp']:.0f} °C" if "cpu_temp" in last else "n/a",
                           f"peak {max(temps):.0f} °C · limit {r.abort_temp:.0f} °C" if temps else "")
            self.c_gpu.set(f"{last['gpu_temp']:.0f} °C" if "gpu_temp" in last else "n/a", "")
            self.c_clock.set(f"{last['cpu_freq']:.0f} MHz" if last.get("cpu_freq") else "n/a", "")
            self.c_fan.set(f"{last['fan_cpu']:.0f} RPM" if "fan_cpu" in last else "n/a", "")
            fr = [s["cpu_freq"] for s in smp if s.get("cpu_freq")]
            self.chart_t.set_series([("CPU", RED, [s["cpu_temp"] for s in smp if "cpu_temp" in s]),
                                     ("GPU", BLUE, [s["gpu_temp"] for s in smp if "gpu_temp" in s])])
            if fr and fr[0]:
                self.chart_c.set_series([("Clock kept", GREEN, [f / fr[0] * 100.0 for f in fr])])
        if r.state != "running":
            self._finish()

    def _finish(self):
        self.timer.stop()
        r = self.run
        self.go.setEnabled(True)
        self.stop_btn.setEnabled(False)
        res = r.result or {}
        sc = res.get("cooling_score")
        self.badge.set_value(sc, res.get("grade", "–"))
        title = {"cpu": "CPU", "full": "Full-load", "ram": "RAM"}.get(res.get("kind"), "Stress") + " test finished"
        if res.get("aborted"):
            title = "Stopped by the safety limit"
        elif res.get("stopped_early"):
            title = "Stopped early"
        self.r_title.setText(f'{title} · cooling grade {res.get("grade", "–")}')
        self.r_verdict.setText(res.get("verdict", ""))
        mt = res.get("max_temp")
        rt, ev, fm = res.get("retention"), res.get("throttle_events"), res.get("fan_max")
        self.r_kv.set({
            "Load generator": res.get("tool", ""), "Time run": f'{res.get("seconds_run", 0)} s',
            "Peak CPU temperature": f"{mt:.0f} °C" if mt is not None else "n/a",
            "Average CPU temperature": f'{res["avg_temp"]:.0f} °C' if res.get("avg_temp") is not None else "n/a",
            "Time to reach 80 °C": f'{res["t_to_80"]:.0f} s' if res.get("t_to_80") is not None else "never reached",
            "CPU clock kept under load": f"{rt:.0f}% of its starting speed" if rt is not None else "n/a (too short to measure)",
            "Thermal throttle events": f"{ev:.0f}" if ev is not None else "not exposed by this system",
            "Peak GPU temperature": f'{res["gpu_max_temp"]:.0f} °C' if res.get("gpu_max_temp") is not None else "n/a",
            "Peak CPU fan speed": f"{fm:.0f} RPM" if fm is not None else "n/a",
            "RAM errors": ("none" if res.get("mem_errors") == 0 else str(res["mem_errors"])) if res.get("mem_errors") is not None else "not tested",
            "Ended because": res.get("aborted") or ("stopped by you" if res.get("stopped_early") else "completed normally"),
        })
        self.res.setVisible(True)
        self.info.setText("Done. Results are saved below so you can compare after cleaning the fans or repasting.")
        self.refresh()

    def run_disk(self):
        self.disk_btn.setEnabled(False)
        self.info.setText("Running the disk speed test (about 10 seconds)…")

        def apply(d):
            self.disk_btn.setEnabled(True)
            if not d:
                self.info.setText("Disk test failed.")
                return
            T.save_stress("disk", 0, d)
            self.info.setText(f'Disk: write {d["write_mbs"]:.0f} MB/s · read {d["read_mbs"]:.0f} MB/s · '
                              f'random reads {d["rand_iops"]:.0f} IOPS — {d["class"]}. '
                              "(Approximate: the OS cache cannot be fully bypassed without root.)")
            self.refresh()
        self.load(S.disk_test, apply, lambda: self.disk_btn.setEnabled(True))


# --------------------------------------------------------------------------- Insights
class InsightsPage(Page):
    title, icon, ttl = "Insights", "💡", 60

    def __init__(self, win):
        super().__init__(win)
        self.why_btn = self.button("🔍  Why is it slow right now?", self.diagnose, primary=True)
        self.head("Insights", "Plain-language diagnosis of what is wrong now, and what the history says is changing", self.why_btn)
        body = QWidget()
        v = QVBoxLayout(body)
        v.setContentsMargins(0, 0, 8, 0)
        v.setSpacing(14)
        self.headline = QLabel("Press the button while the laptop feels slow, hot or noisy.")
        self.headline.setObjectName("big")
        self.headline.setWordWrap(True)
        v.addWidget(self.headline)
        self.now = QTextBrowser()
        self.now.setMinimumHeight(190)
        self.now.setOpenLinks(False)
        v.addWidget(self.now)
        self.stats = KV()
        self.stats.setMinimumHeight(240)
        v.addWidget(self.stats)
        h2 = QLabel("What the history shows")
        h2.setObjectName("big")
        v.addWidget(h2)
        self.feed = QTextBrowser()
        self.feed.setMinimumHeight(260)
        v.addWidget(self.feed)
        self.outer.addWidget(scroll_wrap(body), 1)

    @staticmethod
    def _html(items):
        out = []
        for it in items:
            c = SEV_COLOR.get(it["severity"], SUBTLE)
            out.append(
                f'<p style="margin:0 0 12px 0"><span style="color:{c};font-weight:700">● {html.escape(it["title"])}</span><br>'
                f'{html.escape(it["detail"])}'
                + (f'<br><span style="color:{MUTED}">→ {html.escape(it["fix"])}</span>' if it.get("fix") else "") + "</p>")
        return "".join(out) or "<p>Nothing to report.</p>"

    def refresh(self, done=None):
        def work():
            b = None
            m = SE.shared().metrics()
            b = m.get("batt_health")
            return IE.trend_findings(IE.load_history(30), batt_health=b)

        def apply(f):
            self.feed.setHtml(self._html(f))
        self.load(work, apply, done)

    def diagnose(self):
        self.why_btn.setEnabled(False)
        self.headline.setText("Measuring for a few seconds…")

        def work():
            return IE.why_slow(IE.gather_context(SE.shared()))

        def apply(r):
            self.headline.setText(r["headline"])
            self.now.setHtml(self._html(r["reasons"]) if r["reasons"] else "<p>Everything measured looks normal.</p>")
            self.stats.set(r["stats"])
        self.load(work, apply, lambda: self.why_btn.setEnabled(True))


# --------------------------------------------------------------------------- System Identity
class IdentityPage(Page):
    title, icon, ttl = "System Identity", "🧬", 600

    def __init__(self, win):
        super().__init__(win)
        self.head("System Identity", "What exactly is inside: CPU codename and features, caches, CPU security status, "
                  "PCI devices, display panels and RAM checks")
        body = QWidget()
        v = QVBoxLayout(body)
        v.setContentsMargins(0, 0, 8, 0)
        v.setSpacing(14)

        def title_lbl(t):
            l = QLabel(t)
            l.setObjectName("big")
            v.addWidget(l)
        title_lbl("Processor")
        self.cpu = KV()
        self.cpu.setMinimumHeight(320)
        v.addWidget(self.cpu)
        self.feat = QTextBrowser()
        self.feat.setMinimumHeight(170)
        v.addWidget(self.feat)
        title_lbl("Caches")
        self.cache = Table(["Level", "Type", "Size", "Ways", "Line (bytes)", "Shared by CPUs"], search=False)
        self.cache.setMinimumHeight(190)
        v.addWidget(self.cache)
        title_lbl("CPU security mitigations (kernel-reported)")
        self.mit = Table(["Vulnerability", "Status"], search=False, widths=[220, 0])
        self.mit.setMinimumHeight(330)
        v.addWidget(self.mit)
        title_lbl("PCI devices")
        self.pci = Table(["Slot", "Vendor", "Type", "ID", "Driver", "Link now", "Link max"], widths=[110, 110, 160, 100, 140, 150, 0])
        self.pci.setMinimumHeight(340)
        v.addWidget(self.pci)
        title_lbl("Display panels (from EDID)")
        self.disp = Table(["Connector", "Panel", "Maker", "Resolution", "Size", "PPI", "Year"], search=False)
        self.disp.setMinimumHeight(130)
        v.addWidget(self.disp)
        title_lbl("Memory checks")
        self.mem = QTextBrowser()
        self.mem.setMinimumHeight(110)
        v.addWidget(self.mem)
        self.outer.addWidget(scroll_wrap(body), 1)

    def refresh(self, done=None):
        import hw_database as H
        import collectors as C

        def work():
            r = H.cpu_report()
            return {"cpu": r, "pci": H.pci_devices(), "disp": H.displays(),
                    "mem": H.memory_findings(C.ram_modules().get("slots", []))}

        def apply(d):
            c = d["cpu"]
            self.cpu.set({
                "Name": c["name"], "Vendor": c["vendor"], "Codename": c["codename"],
                "Process / launch": (f'{c["process_nm"]} nm · {c["launch_year"]}' if c["process_nm"] else "not in database"),
                "Family / model / stepping": f'{c["family"]} · {c["model"]} · {c["stepping"]}',
                "Microcode": c["microcode"] or "n/a", "Logical CPUs": str(c["threads"]),
                "Instruction level": c["isa_level"],
                "Running in a VM": "yes" if c["virtualized"] else "no",
            })
            self.feat.setHtml("".join(
                f'<p style="margin:0 0 6px 0"><b style="color:{BLUE}">{html.escape(g)}</b>: {html.escape(", ".join(n))}</p>'
                for g, n in c["feature_groups"].items()) or "<p>No feature flags available.</p>")
            self.cache.set_rows([[x["level"], x["type"], x["size"], x["ways"], x["line"], x["shared_with"]] for x in c["caches"]])
            self.mit.set_rows([[m["name"], m["status"]] for m in c["mitigations"]], [m["severity"] for m in c["mitigations"]])
            self.pci.set_rows([[p["slot"], p["vendor"], p["class"], p["id"], p["driver"], p["link"], p["link_max"]] for p in d["pci"]],
                              ["med" if p["link_downgraded"] and p["class"].startswith(("VGA", "3D", "NVMe")) else None for p in d["pci"]])
            self.disp.set_rows([[x["connector"], x["name"], x["maker"], f'{x["width_px"]}×{x["height_px"]}',
                                 f'{x["size_inch"]}"', x["ppi"] or "-", x["year"]] for x in d["disp"]])
            self.mem.setHtml(self._mem_html(d["mem"]))
        self.load(work, apply, done)

    @staticmethod
    def _mem_html(items):
        if not items:
            return "<p>No RAM issues found (or module details need Unlock Root Telemetry).</p>"
        return "".join(f'<p style="margin:0 0 8px 0"><b style="color:{SEV_COLOR.get(i["severity"], SUBTLE)}">● {html.escape(i["title"])}</b>'
                       f'<br>{html.escape(i["detail"])}</p>' for i in items)


# --------------------------------------------------------------------------- Native Benchmark
class NativeBenchPage(Page):
    title, icon, ttl = "Native Benchmark", "🚀", 10 ** 9
    SUITES = [("Quick suite (about 15 s)", ("quick", 0.5, None)), ("Full suite (about 45 s)", ("full", 2.0, None)),
              ("CPU only", ("cpu", 1.0, "int_alu,fp64,fp_vector,matmul,sha256")),
              ("Memory only (bandwidth + latency)", ("mem", 1.0, "memory,latency"))]
    STAB = [("30 seconds", 30), ("2 minutes", 120), ("10 minutes", 600), ("30 minutes", 1800), ("1 hour", 3600)]
    LIMITS = [("90 °C (cautious)", 90), ("95 °C (default)", 95), ("98 °C (maximum)", 98)]

    def __init__(self, win):
        super().__init__(win)
        import native_bench as NB
        self.NB = NB
        self.run = None
        self.suite, self.stab, self.lim = QComboBox(), QComboBox(), QComboBox()
        for box, items, idx in ((self.suite, self.SUITES, 0), (self.stab, self.STAB, 1), (self.lim, self.LIMITS, 1)):
            for label, v in items:
                box.addItem(label, v)
            box.setCurrentIndex(idx)
        self.go_suite = self.button("▶  Run benchmark", self.start_suite, primary=True)
        self.go_stab = self.button("🛡  Run stability test", self.start_stab)
        self.stop_btn = self.button("■  Stop", self.stop)
        self.stop_btn.setEnabled(False)
        self.head("Native Benchmark", "Compiled C engine: integer, FP, SIMD, matrix, SHA-256, memory bandwidth and latency — "
                  "plus a stability test that verifies every result")
        ctl = QHBoxLayout()
        ctl.setSpacing(10)
        for lab, w in (("Benchmark", self.suite),):
            l = QLabel(lab); l.setObjectName("muted"); ctl.addWidget(l); ctl.addWidget(w)
        ctl.addWidget(self.go_suite)
        ctl.addSpacing(18)
        for lab, w in (("Stability length", self.stab), ("Safety limit", self.lim)):
            l = QLabel(lab); l.setObjectName("muted"); ctl.addWidget(l); ctl.addWidget(w)
        ctl.addWidget(self.go_stab)
        ctl.addWidget(self.stop_btn)
        ctl.addStretch(1)
        self.outer.addLayout(ctl)
        self.info = QLabel("Results are compared with your own previous runs on this laptop. "
                           "Keep the charger connected and avoid heavy work while a benchmark runs.")
        self.info.setObjectName("muted")
        self.info.setWordWrap(True)
        self.outer.addWidget(self.info)

        body = QWidget()
        v = QVBoxLayout(body)
        v.setContentsMargins(0, 0, 8, 0)
        v.setSpacing(14)
        cards = QHBoxLayout()
        self.c_state, self.c_temp, self.c_clock, self.c_rate = Card("Progress"), Card("CPU temperature"), Card("CPU clock"), Card("Throughput")
        for c in (self.c_state, self.c_temp, self.c_clock, self.c_rate):
            cards.addWidget(c)
        v.addLayout(cards)

        def lbl(t):
            l = QLabel(t); l.setObjectName("big"); v.addWidget(l); return l
        self.h_cpu = lbl("CPU performance")
        self.t_cpu = Table(["Test", "One thread", "All threads", "Scaling", "vs last run", "vs your best"], search=False, widths=[300, 130, 130, 90, 110, 0])
        self.t_cpu.setMinimumHeight(240)
        v.addWidget(self.t_cpu)
        self.h_mem = lbl("Memory bandwidth (GB/s)")
        self.t_mem = Table(["Operation", "One thread", "All threads", "vs your best (all threads)"], search=False, widths=[220, 130, 130, 0])
        self.t_mem.setMinimumHeight(170)
        v.addWidget(self.t_mem)
        self.h_lat = lbl("Memory latency by working-set size (cache levels)")
        self.chart_lat = TrendChart("Latency per access (ns) — steps show where L1, L2, L3 and RAM begin")
        v.addWidget(framed(self.chart_lat))
        self.t_lat = Table(["Working set", "Latency (ns)"], search=False)
        self.t_lat.setMinimumHeight(260)
        v.addWidget(self.t_lat)
        self.sumkv = KV()
        self.sumkv.setMinimumHeight(220)
        v.addWidget(self.sumkv)

        self.h_stab = lbl("Stability test")
        self.chart_rate = TrendChart("Verified work per second (a falling line means the CPU is slowing down)")
        self.chart_tmp = TrendChart("CPU temperature during the test (°C)")
        v.addWidget(framed(self.chart_rate))
        v.addWidget(framed(self.chart_tmp))
        self.res = QFrame()
        self.res.setObjectName("card")
        rl = QHBoxLayout(self.res)
        rl.setContentsMargins(20, 16, 20, 16)
        rl.setSpacing(20)
        self.badge = Ring("Stability", invert=True)
        rl.addWidget(self.badge)
        rc = QVBoxLayout()
        self.r_title = QLabel(""); self.r_title.setObjectName("big"); self.r_title.setWordWrap(True)
        self.r_verdict = QLabel(""); self.r_verdict.setWordWrap(True)
        self.r_kv = KV(); self.r_kv.setMinimumHeight(330)
        for w in (self.r_title, self.r_verdict, self.r_kv):
            rc.addWidget(w)
        rl.addLayout(rc, 1)
        self.res.setVisible(False)
        v.addWidget(self.res)
        lbl("Previous stability tests")
        self.hist = Table(["When", "Length", "Result", "Errors", "Speed change", "Peak CPU"], search=False, widths=[160, 90, 190, 80, 110, 0])
        self.hist.setMinimumHeight(200)
        v.addWidget(self.hist)
        for tb in (self.t_cpu, self.t_mem, self.t_lat, self.hist):      # keep measured order; headers still sortable
            tb.t.horizontalHeader().setSortIndicator(-1, Qt.SortOrder.AscendingOrder)
        self.outer.addWidget(scroll_wrap(body), 1)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._poll)

    # ---- history table
    def refresh(self, done=None):
        def work():
            return [h for h in T.stress_history(60) if h.get("kind") == "native_stability"]

        def apply(rows):
            out, lv = [], []
            for h in rows:
                e = h.get("errors_total", 0)
                dr = h.get("drop_pct")
                out.append([(time.strftime("%Y-%m-%d %H:%M", time.localtime(h["ts"])), h["ts"]), f'{h.get("seconds", 0):.0f} s',
                            h.get("status", "-"), str(e), f"{-dr:+.0f}%" if dr is not None else "-",
                            f'{h["max_temp"]:.0f} °C' if h.get("max_temp") is not None else "-"])
                lv.append("high" if e else "med" if (dr or 0) > 15 else "ok")
            self.hist.set_rows(out, lv)
        self.load(work, apply, done)

    # ---- starting
    def _begin(self, run, label):
        if not run.start():
            self.info.setText("⚠  " + run.reason)
            return
        self.run = run
        for b in (self.go_suite, self.go_stab):
            b.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.res.setVisible(False)
        self.info.setText(f"{label} — using {run.info['flags']} ({run.info['compiler'].split(' (')[0]}). You can keep using the laptop, "
                          "but results are best when it is idle.")
        self.timer.start(1000)
        self._poll()

    def start_suite(self):
        if self.run and self.run.state == "running":
            return
        _, secs, only = self.suite.currentData()
        self._begin(self.NB.NativeRun("suite", seconds=secs, only=only, abort_temp=self.lim.currentData()), "Benchmark running")
        self.h_stab.setVisible(False); self.chart_rate.parentWidget().setVisible(False); self.chart_tmp.parentWidget().setVisible(False)

    def start_stab(self):
        if self.run and self.run.state == "running":
            return
        self.h_stab.setVisible(True); self.chart_rate.parentWidget().setVisible(True); self.chart_tmp.parentWidget().setVisible(True)
        self._begin(self.NB.NativeRun("stability", stability_s=self.stab.currentData(), abort_temp=self.lim.currentData()),
                    "Stability test running")

    def stop(self):
        if self.run:
            self.run.stop()
            self.info.setText("Stopping…")

    def stop_all(self):
        self.timer.stop()
        if self.run and self.run.state == "running":
            self.run.stop()
            self.run.join(8)

    # ---- live
    def _poll(self):
        r = self.run
        if not r:
            return
        last = r.samples[-1] if r.samples else {}
        el = time.time() - r.t0
        pct = 100 if r.state == "done" else r.pct
        self.c_state.set(f"{pct}%" if r.kind == "suite" else f"{min(el, r.stability_s):.0f} / {r.stability_s:.0f} s",
                         (r.stage or "starting") if r.state == "running" else r.state)
        t = last.get("cpu_temp")
        self.c_temp.set(f"{t:.0f} °C" if t is not None else "n/a", f"limit {r.abort_temp:.0f} °C")
        self.c_clock.set(f'{last["cpu_mhz"]:.0f} MHz' if last.get("cpu_mhz") else "n/a", "")
        self.c_rate.set(f'{last["rate"]:.0f} units/s' if last.get("rate") else "–", "")
        if r.kind == "stability":
            rt = [s["rate"] for s in r.samples if s.get("rate")]
            tp = [s["cpu_temp"] for s in r.samples if "cpu_temp" in s]
            self.chart_rate.set_series([("Work/s", GREEN, rt)])
            self.chart_tmp.set_series([("CPU", RED, tp)])
        if r.state != "running" or (r._proc and r._proc.poll() is not None and r.result is not None):
            if r.state != "running" or r.result is not None:
                self._finish()

    def _finish(self):
        self.timer.stop()
        r = self.run
        for b in (self.go_suite, self.go_stab):
            b.setEnabled(True)
        self.stop_btn.setEnabled(False)
        if r.result is None:
            self.info.setText("⚠  " + (r.reason or "The benchmark ended without a result."))
            return
        res = r.result
        if r.reason:
            self.info.setText("⚠  " + r.reason)
        if r.kind == "suite":
            self._show_suite(res)
        else:
            self._show_stab(res)
        self.refresh()

    @staticmethod
    def _pct(c):
        if not c or c.get("vs_last_pct") is None:
            return ("first run", -1e9)
        return (f'{c["vs_last_pct"]:+.1f}%', c["vs_last_pct"])

    def _show_suite(self, res):
        rows, lv = [], []
        for t in res["tests"]:
            mc = t.get("multi_cmp")
            best = mc.get("vs_best_pct") if mc else None
            rows.append([t["label"], f'{t["single"]:,.1f} {t["unit"]}', f'{t["multi"]:,.1f} {t["unit"]}', f'{t["scaling"]:.2f}×',
                         self._pct(mc), (f"{best:+.1f}%" if best is not None else "first run")])
            lv.append("high" if best is not None and best < -20 else "med" if best is not None and best < -8 else None)
        self.t_cpu.set_rows(rows, lv)
        m = res.get("memory")
        rows, lv = [], []
        if m:
            for k, name in (("read", "Read"), ("write", "Write"), ("copy", "Copy")):
                b = (m.get("cmp") or {}).get(f"{k}_multi_gbs", {}).get("vs_best_pct")
                rows.append([name, f'{m[f"{k}_single_gbs"]:.1f}', f'{m[f"{k}_multi_gbs"]:.1f}', f"{b:+.1f}%" if b is not None else "first run"])
                lv.append("med" if b is not None and b < -15 else None)
        self.t_mem.set_rows(rows, lv)
        lat = res.get("latency") or []
        self.chart_lat.set_series([("ns", BLUE, [p["ns"] for p in lat])] if lat else [])
        self.t_lat.set_rows([[(f'{p["size_kb"]} KB' if p["size_kb"] < 1024 else f'{p["size_kb"] // 1024} MB', p["size_kb"]),
                              (f'{p["ns"]:.1f}', p["ns"])] for p in lat], [None] * len(lat))
        ls = res.get("latency_summary") or {}
        kv = {"Result vs your own best": (f'{res["index_vs_best"]:.0f}%  (100% = as good as your best run)'
                                         if res.get("index_vs_best") is not None else "first run — saved as your baseline"),
              "Threads used": str(res.get("threads")), "Built with": f'{res.get("flags")} · {res.get("compiler", "").split(" (")[0]}',
              "Peak CPU temperature": f'{res["max_temp"]:.0f} °C' if res.get("max_temp") is not None else "n/a",
              "CPU clock during run": (f'{res["clock_avg_mhz"]:.0f} MHz average, {res["clock_min_mhz"]:.0f} MHz lowest'
                                       if res.get("clock_avg_mhz") else "n/a"),
              "Thermal throttle events": (f'{res["throttle_events"]:.0f}' if res.get("throttle_events") is not None else "not exposed"),
              "Memory (L1 → RAM latency)": (f'{ls["l1_ns"]:.1f} ns → {ls["dram_ns"]:.0f} ns' if ls else "n/a")}
        if res.get("stopped_early"):
            kv["Note"] = "Stopped early — these numbers were not saved to your history."
        self.sumkv.set(kv)
        self.info.setText("Done. Numbers are saved so the next run shows whether the laptop got faster or slower.")

    def _show_stab(self, res):
        g = res.get("grade", "-")
        self.badge.set_value({"A": 100, "C": 55, "F": 5}.get(g, 0), g)
        self.r_title.setText(f'{res.get("status", "")} · {res.get("seconds", 0):.0f} s')
        self.r_verdict.setText(res.get("verdict", ""))
        e = res.get("errors") or {}
        dr = res.get("drop_pct")
        self.r_kv.set({
            "Verified work units": f'{res.get("units", 0):,.0f}', "Total errors": str(res.get("errors_total", 0)),
            "Integer / float / SHA-256 / memory errors": f'{e.get("integer", 0)} / {e.get("float", 0)} / {e.get("sha", 0)} / {e.get("memory", 0)}',
            "Speed change start → end": f"{-dr:+.0f}%" if dr is not None else "n/a (run too short)",
            "Peak CPU temperature": f'{res["max_temp"]:.0f} °C' if res.get("max_temp") is not None else "n/a",
            "CPU clock (avg / lowest)": (f'{res["clock_avg_mhz"]:.0f} / {res["clock_min_mhz"]:.0f} MHz' if res.get("clock_avg_mhz") else "n/a"),
            "Memory tested per thread": f'{res.get("mem_mb_per_thread", 0):.0f} MB', "Threads": str(res.get("threads")),
            "Ended because": self.run.reason or ("stopped by you" if res.get("stopped_early") else "completed normally"),
        })
        self.res.setVisible(True)
        self.info.setText("Done. A healthy machine reports zero errors; any error means the hardware (or an overclock) is unstable.")
