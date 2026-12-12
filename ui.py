# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Extreme GUI (PyQt6) — deep hardware intelligence, live charts & diagnostics."""
from __future__ import annotations

import collections
import html
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback

import psutil
from PyQt6.QtCore import (QObject, QPointF, QRectF, QRunnable, Qt, QThread, QThreadPool, QTimer,
                          QUrl, pyqtSignal)
from PyQt6.QtGui import (QBrush, QColor, QDesktopServices, QFont, QLinearGradient, QPainter,
                         QPainterPath, QPen)
from PyQt6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
                             QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                             QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QProgressBar,
                             QPushButton, QScrollArea, QSizePolicy, QSpinBox, QStackedWidget,
                             QTableWidget, QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

import architecture as A
import benchmarks as B
import collectors as C
import diagnostic_tests as DT
import diagnostics as D
import health_engine as H
import privileged_helper as PH
import report as R
import security_audit as SA
import smart_notify as SN  # noqa: F401
import tracker as T
from version import VERSION

# ----------------------------------------------------------------------------- SysInsight Pro Palette & QSS
BG = "#0B0F17"
SIDEBAR_BG = "#101520"
PANEL = "#121824"
PANEL2 = "#151D2B"
INSET = "#0E131D"
TAB_ACTIVE = "#1D2638"
NAV_ACTIVE_BG = "#1A2438"
NAV_ACTIVE_BORDER = "#2B3B58"
BORDER = "#222C3F"
DIVIDER = "#1B2334"

TEXT = "#E6ECF5"
MUTED = "#8B98B0"
SUBTLE = "#64728C"

ACCENT = "#3B82F6"
ACCENT_HOVER = "#2563EB"
ACCENT_TEXT = "#60A5FA"
BLUE = "#38BDF8"
GREEN = "#22C55E"
AMBER = "#EAB308"
ORANGE = "#F97316"
RED = "#EF4444"
PURPLE = "#A855F7"

LEVEL = {
    "CRITICAL": RED,
    "Critical": RED,
    "POOR": ORANGE,
    "Worse": ORANGE,
    "HIGH": RED,
    "high": RED,
    "WARNING": AMBER,
    "MEDIUM": AMBER,
    "FAIR": AMBER,
    "Ok": AMBER,
    "med": AMBER,
    "LOW": BLUE,
    "Fine": BLUE,
    "low": BLUE,
    "GOOD": GREEN,
    "EXCELLENT": GREEN,
    "Good": GREEN,
    "ok": GREEN,
    "INFORMATIONAL": MUTED,
    "info": MUTED,
    "UNKNOWN": "#64748B",
    "UNSUPPORTED": "#64748B",
}


def _status_color(status: str | None) -> str:
    return LEVEL.get(status or "", MUTED)


def _score_color(score: float | None, invert: bool = True) -> str:
    if score is None:
        return "#475569"
    s = max(0.0, min(100.0, float(score)))
    if not invert:
        s = 100.0 - s
    if s >= 85:
        return GREEN
    if s >= 70:
        return BLUE
    if s >= 55:
        return AMBER
    if s >= 35:
        return ORANGE
    return RED


def _score_label(score: float | None, invert: bool = False) -> str:
    if score is None:
        return "UNKNOWN"
    s = max(0.0, min(100.0, float(score)))
    if not invert:
        s = 100.0 - s
    if s >= 85:
        return "Good"
    if s >= 70:
        return "Fine"
    if s >= 55:
        return "Ok"
    if s >= 35:
        return "Worse"
    return "Critical"


def _bitrate_unit(bytes_per_sec: float | int | None) -> str:
    bits = max(0.0, float(bytes_per_sec or 0)) * 8.0
    if bits < 1000:
        return "bps"
    if bits < 1_000_000:
        return "Kbps"
    if bits < 1_000_000_000:
        return "Mbps"
    return "Gbps"


MONO_FONT = "'JetBrains Mono','Ubuntu Mono','DejaVu Sans Mono','Liberation Mono',monospace"
SANS_FONT = "'DM Sans','Inter','Ubuntu','Noto Sans','Segoe UI',sans-serif"

QSS = f"""
* {{ font-family: {SANS_FONT}; }}
QWidget {{ background: {BG}; color: {TEXT}; font-size: 13px; }}
QLabel {{ background: transparent; }}
QLabel#h1 {{ font-size: 20px; font-weight: 700; color: {TEXT}; }}
QLabel#h2 {{ font-size: 14px; font-weight: 600; color: {TEXT}; }}
QLabel#big {{ font-size: 19px; font-weight: 700; font-family: {MONO_FONT}; color: {TEXT}; }}
QLabel#kpi {{ font-size: 28px; font-weight: 700; font-family: {MONO_FONT}; color: {TEXT}; }}
QLabel#kpi_md {{ font-size: 21px; font-weight: 700; font-family: {MONO_FONT}; color: {TEXT}; }}
QLabel#mono {{ font-family: {MONO_FONT}; color: {TEXT}; }}
QLabel#mono_muted {{ font-family: {MONO_FONT}; color: {MUTED}; font-size: 11.5px; }}
QLabel#muted {{ color: {MUTED}; font-size: 12px; }}
QLabel#logo {{ font-size: 16px; font-weight: 700; color: {TEXT}; }}
QLabel#crumb_app {{ color: {MUTED}; font-size: 13px; font-weight: 500; }}
QLabel#crumb_sep {{ color: #475569; font-size: 13px; }}
QLabel#crumb_page {{ color: {TEXT}; font-size: 14px; font-weight: 600; }}

QFrame#sidebar {{ background: {SIDEBAR_BG}; border-right: 1px solid {BORDER}; }}
QFrame#topbar {{ background: {BG}; border-bottom: 1px solid {BORDER}; }}
QFrame#card {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 10px; }}
QFrame#inset {{ background: {INSET}; border: 1px solid #1E2738; border-radius: 8px; }}
QFrame#subtile {{ background: {PANEL}; border: 1px solid {BORDER}; border-radius: 8px; }}
QFrame#subtile:hover {{ background: #161E2E; border-color: #2E3D59; }}
QFrame#hline {{ background: {DIVIDER}; max-height: 1px; min-height: 1px; border: none; }}

QPushButton {{
    background: {PANEL2};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 6px 13px;
    color: {TEXT};
    font-size: 12px;
    font-weight: 500;
}}
QPushButton:hover {{ border-color: {ACCENT}; background: #1A2438; }}
QPushButton:disabled {{ color: {SUBTLE}; border-color: #1A2233; }}
QPushButton#primary {{
    background: {ACCENT};
    color: #FFFFFF;
    border: none;
    font-weight: 600;
    padding: 7px 14px;
}}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; }}
QPushButton#primary:disabled {{ background: #1E3A6E; color: #94A3B8; }}
QPushButton#danger {{
    background: rgba(239,68,68,0.14);
    color: {RED};
    border: 1px solid rgba(239,68,68,0.45);
    font-weight: 600;
}}
QPushButton#danger:hover {{ background: rgba(239,68,68,0.24); }}
QPushButton#link {{
    background: transparent;
    border: none;
    color: {ACCENT_TEXT};
    padding: 2px 4px;
    font-size: 12px;
    font-weight: 600;
}}
QPushButton#link:hover {{ color: #93C5FD; }}
QPushButton#nav {{
    background: transparent;
    border: 1px solid transparent;
    text-align: left;
    padding: 7px 10px;
    border-radius: 8px;
    color: {MUTED};
    font-size: 12.5px;
    font-weight: 500;
}}
QPushButton#nav:hover {{ background: {PANEL2}; color: {TEXT}; }}
QPushButton#nav:checked {{
    background: {NAV_ACTIVE_BG};
    border: 1px solid {NAV_ACTIVE_BORDER};
    color: {ACCENT_TEXT};
    font-weight: 600;
}}

QLineEdit, QComboBox, QSpinBox {{
    background: {INSET};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 6px 10px;
    color: {TEXT};
    font-size: 12px;
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {ACCENT}; }}
QComboBox::drop-down {{ border: none; width: 20px; }}

QTableWidget {{
    background: {PANEL};
    alternate-background-color: #141B29;
    border: 1px solid {BORDER};
    border-radius: 8px;
    gridline-color: transparent;
    selection-background-color: rgba(59,130,246,0.22);
    selection-color: {TEXT};
    font-size: 12px;
}}
QTableWidget::item {{
    padding: 4px 8px;
    border-bottom: 1px solid {DIVIDER};
}}
QTreeWidget {{
    background: {PANEL};
    alternate-background-color: #141B29;
    border: 1px solid {BORDER};
    border-radius: 8px;
    selection-background-color: rgba(59,130,246,0.22);
    selection-color: {TEXT};
    color: {TEXT};
    font-size: 12px;
}}
QTreeWidget::item {{ padding: 3px 6px; border-bottom: 1px solid {DIVIDER}; }}
QTreeWidget::indicator {{ width: 14px; height: 14px; border: 1px solid {BORDER}; border-radius: 3px; background: {INSET}; }}
QTreeWidget::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}
QHeaderView::section {{
    background: {PANEL2};
    color: {MUTED};
    padding: 7px 9px;
    border: none;
    border-bottom: 1px solid {BORDER};
    font-size: 11px;
    font-weight: 600;
}}

QTabWidget::pane {{ border: none; top: 8px; }}
QTabBar {{
    background: {INSET};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 3px;
}}
QTabBar::tab {{
    background: transparent;
    color: {MUTED};
    padding: 6px 12px;
    margin: 2px;
    border-radius: 6px;
    border: 1px solid transparent;
    font-size: 12px;
    font-weight: 500;
}}
QTabBar::tab:hover {{ color: {TEXT}; }}
QTabBar::tab:selected {{
    background: {TAB_ACTIVE};
    color: {TEXT};
    border: 1px solid #2D3B55;
    font-weight: 600;
}}

QProgressBar {{
    background: {DIVIDER};
    border: none;
    border-radius: 4px;
    max-height: 7px;
    min-height: 7px;
    color: transparent;
}}
QProgressBar::chunk {{ background: {BLUE}; border-radius: 4px; }}

QScrollBar:vertical {{ background: transparent; width: 8px; margin: 0; }}
QScrollBar::handle:vertical {{ background: #242F45; border-radius: 4px; min-height: 28px; }}
QScrollBar::handle:vertical:hover {{ background: #33425F; }}
QScrollBar:horizontal {{ background: transparent; height: 8px; margin: 0; }}
QScrollBar::handle:horizontal {{ background: #242F45; border-radius: 4px; min-width: 28px; }}
QScrollBar::handle:horizontal:hover {{ background: #33425F; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}

QPlainTextEdit {{
    background: {INSET};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 8px;
    font-family: {MONO_FONT};
    font-size: 12px;
    color: {TEXT};
}}
QCheckBox {{ background: transparent; spacing: 8px; font-size: 12.5px; }}
QToolTip {{ background: {PANEL2}; color: {TEXT}; border: 1px solid {BORDER}; padding: 4px 8px; }}
QMenu {{ background: {PANEL}; border: 1px solid {BORDER}; color: {TEXT}; padding: 4px; }}
QMenu::item {{ padding: 6px 14px; border-radius: 5px; }}
QMenu::item:selected {{ background: {NAV_ACTIVE_BG}; color: {ACCENT_TEXT}; }}
"""


# ----------------------------------------------------------------------------- background jobs
class _Dispatcher(QObject):
    call = pyqtSignal(object, object)

    def __init__(self):
        super().__init__()
        self.call.connect(self._do)

    def _do(self, cb, res):
        try:
            cb(res)
        except Exception:
            traceback.print_exc()


_disp: _Dispatcher | None = None


class _Job(QRunnable):
    def __init__(self, fn, args, cb, wrap_status: bool = False):
        super().__init__()
        self.fn, self.args, self.cb, self.wrap_status = fn, args, cb, wrap_status

    def run(self):
        try:
            res = self.fn(*self.args)
            payload = (True, res) if self.wrap_status else res
        except Exception as exc:
            traceback.print_exc()
            payload = (False, str(exc) or type(exc).__name__) if self.wrap_status else None
        try:
            if _disp is not None:
                _disp.call.emit(self.cb, payload)
        except RuntimeError:
            pass


def bg(fn, cb, *args):
    QThreadPool.globalInstance().start(_Job(fn, args, cb, wrap_status=False))


def bg_ex(fn, cb, *args):
    QThreadPool.globalInstance().start(_Job(fn, args, cb, wrap_status=True))


def _terminate_pid(pid: int, sig_kill: bool = False) -> tuple[bool, str]:
    sig = signal.SIGKILL if sig_kill else signal.SIGTERM
    try:
        os.kill(pid, sig)
        return True, ""
    except ProcessLookupError:
        return True, "Process already exited."
    except PermissionError:
        flag = "-9" if sig_kill else "-15"
        try:
            proc = subprocess.run(
                ["pkexec", "kill", flag, str(pid)],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45,
            )
            if proc.returncode == 0:
                return True, ""
            err = (proc.stderr or proc.stdout or "").strip()
            return False, err or f"pkexec kill exited with status {proc.returncode}"
        except Exception as exc:
            return False, str(exc)
    except Exception as exc:
        return False, str(exc)


# ----------------------------------------------------------------------------- live sampler
class Sampler(QThread):
    sample = pyqtSignal(dict)

    def run(self):
        net = C.NetMonitor()
        net.sample()
        psutil.cpu_percent(percpu=True)
        try:
            psutil.cpu_times_percent(interval=None)
        except Exception:
            pass
        self_proc = psutil.Process(os.getpid())
        self_proc.cpu_percent(None)
        prev_io, prev_t = psutil.disk_io_counters(), time.time()
        slow = {"gpu": [], "temps": [], "fans": [], "battery": [], "periph": [], "max_temp": None}
        n = 0
        while not self.isInterruptionRequested():
            t0 = time.time()
            cores = psutil.cpu_percent(percpu=True)
            try:
                ct = psutil.cpu_times_percent(interval=None)
                cpu_user = round(float(getattr(ct, "user", 0.0)), 1)
                cpu_sys = round(float(getattr(ct, "system", 0.0)), 1)
                cpu_iowait = round(float(getattr(ct, "iowait", 0.0)), 1)
                cpu_idle = round(float(getattr(ct, "idle", 0.0)), 1)
            except Exception:
                cpu_user = cpu_sys = cpu_iowait = 0.0
                cpu_idle = max(0.0, 100.0 - (sum(cores) / max(len(cores), 1)))
            vm, sw = psutil.virtual_memory(), psutil.swap_memory()
            ns = net.sample()
            io = psutil.disk_io_counters()
            dt = max(t0 - prev_t, 0.001)
            rd = wr = 0.0
            if io and prev_io:
                rd = (io.read_bytes - prev_io.read_bytes) / dt
                wr = (io.write_bytes - prev_io.write_bytes) / dt
            prev_io, prev_t = io, t0
            try:
                freq = psutil.cpu_freq()
                freq = freq.current if freq else None
            except Exception:
                freq = None
            try:
                disk_pct = psutil.disk_usage("/").percent
            except Exception:
                disk_pct = 0
            try:
                self_cpu = round(self_proc.cpu_percent(None) / max(len(cores), 1), 1)
                self_rss = self_proc.memory_info().rss
            except Exception:
                self_cpu, self_rss = 0.0, 0
            # Emit n==0 immediately with fast stats; defer slow hwmon/GPU/upower probes to periodic ticks.
            do_slow = (n >= 1 and n % 2 == 1)
            if do_slow:
                slow["gpu"] = C.gpu_live(wake_sleeping=False)
                slow["temps"], slow["fans"] = C.sensors()
                slow["battery"] = C.battery()
                if n % 15 == 3:
                    slow["periph"] = C.peripheral_batteries()
                temps = [t["current"] for t in slow["temps"]] + [g["temp"] for g in slow["gpu"] if g.get("temp")]
                slow["max_temp"] = max(temps) if temps else None
            s = {
                "cpu": sum(cores) / max(len(cores), 1),
                "cores": cores,
                "cpu_user": cpu_user,
                "cpu_sys": cpu_sys,
                "cpu_iowait": cpu_iowait,
                "cpu_idle": cpu_idle,
                "freq": freq,
                "load": os.getloadavg() if hasattr(os, "getloadavg") else (0.0, 0.0, 0.0),
                "mem_pct": vm.percent,
                "mem_used": vm.used,
                "mem_total": vm.total,
                "swap_pct": sw.percent,
                "down": ns["down"],
                "up": ns["up"],
                "net_tot": ns["totals"],
                "disk_r": max(rd, 0),
                "disk_w": max(wr, 0),
                "disk_pct": disk_pct,
                "procs": len(psutil.pids()),
                "uptime": time.time() - psutil.boot_time(),
                "self_cpu": self_cpu,
                "self_rss": self_rss,
                "slow": do_slow,
            }
            s.update(slow)
            self.sample.emit(s)
            n += 1
            self.msleep(max(120, int((1 - (time.time() - t0)) * 1000)))


# ----------------------------------------------------------------------------- SysInsight Pro Custom Widgets
class StatusBadge(QWidget):
    """Crisp colored square dot + monospace status label matching TSX StatusLabel."""

    def __init__(self, status: str = "UNKNOWN", text: str | None = None):
        super().__init__()
        self._status = status
        self._text = text or status
        self._color = QColor(_status_color(status))
        self.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        self.setMinimumHeight(20)
        self._update_hint()

    def _update_hint(self):
        fm = self.fontMetrics()
        w = 14 + fm.horizontalAdvance(self._text) + 6
        self.setMinimumWidth(max(48, w))

    def set_status(self, status: str, text: str | None = None):
        self._status = status
        self._text = text if text is not None else status
        self._color = QColor(_status_color(status))
        self._update_hint()
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        h = self.height()
        cy = h / 2.0
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(self._color)
        p.drawRoundedRect(QRectF(1, cy - 3.2, 6.4, 6.4), 1.5, 1.5)
        f = QFont(self.font())
        f.setFamily("JetBrains Mono")
        f.setPointSizeF(9.5)
        f.setBold(True)
        p.setFont(f)
        p.setPen(self._color)
        p.drawText(QRectF(12, 0, self.width() - 12, h), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, self._text)


class Ring(QWidget):
    """Crisp TSX-style ring gauge with optional center label & bottom caption."""
    clicked = pyqtSignal()

    def __init__(self, title: str = "", invert: bool = False, clickable: bool = False, size: int = 100, compact: bool = False):
        super().__init__()
        self.title, self.invert, self.v, self.sub = title, invert, None, ""
        self.clickable = clickable
        self.compact = compact
        self._ring_size = size
        self._status_override: str | None = None
        if compact:
            self.setFixedSize(size + 16, size + 30)
        else:
            self.setMinimumSize(136, 155)
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_value(self, v, sub: str = "", status: str | None = None):
        self.v, self.sub = v, sub
        self._status_override = status
        self.update()

    def mousePressEvent(self, e):
        if self.clickable:
            self.clicked.emit()
        super().mousePressEvent(e)

    def _color(self):
        if self._status_override:
            return QColor(_status_color(self._status_override))
        if self.v is None:
            return QColor("#475569")
        return QColor(_score_color(self.v, invert=self.invert))

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        if self.compact:
            side = min(self._ring_size, w - 12, h - 26)
            top_y = 4
        else:
            side = min(w - 24, h - 54)
            top_y = 8
        rect = QRectF((w - side) / 2, top_y, side, side)
        pen = QPen(QColor("#1E2738"), 8)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.drawArc(rect, 0, 360 * 16)
        if self.v is not None:
            pen.setColor(self._color())
            p.setPen(pen)
            p.drawArc(rect, 90 * 16, int(-max(self.v, 0.5) * 3.6 * 16))
        f = QFont(self.font())
        f.setFamily("JetBrains Mono")
        f.setPointSizeF(max(side / 5.5, 10.5))
        f.setBold(True)
        p.setFont(f)
        p.setPen(QColor(TEXT))
        p.drawText(rect, Qt.AlignmentFlag.AlignCenter, "N/A" if self.v is None else f"{self.v:.0f}%")
        if self.title:
            f.setFamily("DM Sans")
            f.setPointSizeF(9.5 if self.compact else 10.5)
            f.setBold(False)
            p.setFont(f)
            p.setPen(QColor(ACCENT_TEXT if self.clickable else MUTED))
            p.drawText(QRectF(0, top_y + side + 6, w, 18), Qt.AlignmentFlag.AlignCenter, self.title)
        if self.sub and not self.compact:
            f.setFamily("JetBrains Mono")
            f.setPointSizeF(8.5)
            p.setFont(f)
            p.setPen(QColor(MUTED))
            p.drawText(QRectF(4, top_y + side + 24, w - 8, 16), Qt.AlignmentFlag.AlignCenter, self.sub)


class Spark(QWidget):
    """Live telemetry sparkline with gridlines, translucent fill & live endpoint marker."""

    def __init__(self, colors=(ACCENT,), maxlen=90, fixed_max=None, height=50, show_grid=True):
        super().__init__()
        self.colors = [QColor(c) for c in colors]
        self.data = [collections.deque([0.0] * maxlen, maxlen=maxlen) for _ in colors]
        self.fixed_max = fixed_max
        self.show_grid = show_grid
        self.setMinimumHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

    def push(self, *vals):
        for d, v in zip(self.data, vals):
            d.append(float(v or 0))
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        if w <= 4 or h <= 4:
            return
        if self.show_grid:
            p.setPen(QPen(QColor(DIVIDER), 1, Qt.PenStyle.DotLine))
            for frac in (0.28, 0.56, 0.84):
                y = h * frac
                p.drawLine(QPointF(0, y), QPointF(w, y))

        mx = self.fixed_max or max(1e-9, max(max(d) for d in self.data) * 1.15)
        for col, d in zip(self.colors, self.data):
            n = len(d)
            step = w / max(n - 1, 1)
            pts = [QPointF(i * step, h - 3 - min(max(v, 0.0) / mx, 1.0) * (h - 7)) for i, v in enumerate(d)]
            path = QPainterPath(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)
            fill = QPainterPath(path)
            fill.lineTo(w, h)
            fill.lineTo(0, h)
            fill.closeSubpath()
            g = QLinearGradient(0, 0, 0, h)
            c1, c2 = QColor(col), QColor(col)
            c1.setAlpha(48)
            c2.setAlpha(0)
            g.setColorAt(0, c1)
            g.setColorAt(1, c2)
            p.fillPath(fill, QBrush(g))
            p.setPen(QPen(col, 1.85, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)

            # Live rightmost point pulse dot
            last = pts[-1]
            halo = QColor(col)
            halo.setAlpha(65)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(halo)
            p.drawEllipse(QPointF(max(3.0, min(w - 3.0, last.x())), last.y()), 4.5, 4.5)
            p.setBrush(col)
            p.drawEllipse(QPointF(max(3.0, min(w - 3.0, last.x())), last.y()), 2.4, 2.4)


class LiveMultiChart(QWidget):
    """Real-time multi-series scrolling chart with axes, gridlines & live legend readout."""

    def __init__(self, title: str, series_defs: list[tuple[str, str, str]], maxlen: int = 90, fixed_max: float | None = 110.0):
        super().__init__()
        self.title = title
        # series_defs: list of (label, hex_color, unit)
        self.defs = series_defs
        self.data = [collections.deque([0.0] * maxlen, maxlen=maxlen) for _ in series_defs]
        self.fixed_max = fixed_max
        self.setMinimumHeight(158)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def push(self, *vals):
        for d, v in zip(self.data, vals):
            d.append(float(v or 0))
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        if w < 60 or h < 60:
            return

        pad_t, pad_b, pad_l, pad_r = 30.0, 14.0, 38.0, 12.0
        gw = max(20.0, w - pad_l - pad_r)
        gh = max(20.0, h - pad_t - pad_b)

        # Header title & live legend values
        f = QFont(self.font())
        f.setPointSizeF(9.5)
        f.setBold(True)
        p.setFont(f)
        p.setPen(QColor(MUTED))
        p.drawText(QRectF(10, 6, 260, 20), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, self.title)

        f_mono = QFont(self.font())
        f_mono.setFamily("JetBrains Mono")
        f_mono.setPointSizeF(9.0)
        f_mono.setBold(True)
        p.setFont(f_mono)
        rx = w - 12
        for (lbl, col, unit), d in reversed(list(zip(self.defs, self.data))):
            val = d[-1] if d else 0.0
            txt = f"● {lbl}: {val:.0f}{unit}"
            tw = p.fontMetrics().horizontalAdvance(txt) + 14
            rx -= tw
            p.setPen(QColor(col))
            p.drawText(QRectF(rx, 6, tw, 20), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, txt)

        mx = self.fixed_max or max(10.0, max(max(d) for d in self.data) * 1.15)
        # Gridlines & Y scale ticks
        f_axis = QFont(f_mono)
        f_axis.setPointSizeF(8.0)
        f_axis.setBold(False)
        p.setFont(f_axis)
        for i in range(4):
            frac = i / 3.0
            y = pad_t + gh * frac
            p.setPen(QPen(QColor(DIVIDER), 1, Qt.PenStyle.DotLine))
            p.drawLine(QPointF(pad_l, y), QPointF(pad_l + gw, y))
            tick_val = mx * (1.0 - frac)
            p.setPen(QColor(SUBTLE))
            p.drawText(QRectF(2, y - 8, pad_l - 6, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{tick_val:.0f}")

        for (_lbl, col_hex, _unit), d in zip(self.defs, self.data):
            col = QColor(col_hex)
            n = len(d)
            step = gw / max(n - 1, 1)
            pts = [
                QPointF(pad_l + i * step, pad_t + gh - min(1.0, max(0.0, v / mx)) * gh)
                for i, v in enumerate(d)
            ]
            path = QPainterPath(pts[0])
            for pt in pts[1:]:
                path.lineTo(pt)
            fill = QPainterPath(path)
            fill.lineTo(pad_l + gw, pad_t + gh)
            fill.lineTo(pad_l, pad_t + gh)
            fill.closeSubpath()
            g = QLinearGradient(0, pad_t, 0, pad_t + gh)
            c1, c2 = QColor(col), QColor(col)
            c1.setAlpha(42)
            c2.setAlpha(0)
            g.setColorAt(0, c1)
            g.setColorAt(1, c2)
            p.fillPath(fill, QBrush(g))
            p.setPen(QPen(col, 2.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)
            last = pts[-1]
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(col)
            p.drawEllipse(last, 3.0, 3.0)


class TrendChart(QWidget):
    """Multi-series time-series trend canvas for historical SQLite windows."""

    def __init__(self, title: str = "Telemetry Trend"):
        super().__init__()
        self.title = title
        self.series: list[tuple[str, str, list[float]]] = []
        self.setMinimumHeight(210)

    def set_series(self, series: list[tuple[str, str, list[float]]]):
        self.series = [(lbl, col, vals) for lbl, col, vals in series if vals]
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())
        p.setPen(QColor(MUTED))
        p.drawText(QRectF(12, 6, w - 24, 20), Qt.AlignmentFlag.AlignLeft, self.title)
        if not self.series:
            p.drawText(QRectF(0, 0, w, h), Qt.AlignmentFlag.AlignCenter, "Waiting for background telemetry samples…")
            return
        pad_t, pad_b, pad_l, pad_r = 34.0, 26.0, 42.0, 16.0
        gw, gh = max(20.0, w - pad_l - pad_r), max(20.0, h - pad_t - pad_b)
        all_vals = [v for _, _, vals in self.series for v in vals]
        mx = max(100.0, max(all_vals) * 1.05) if all_vals else 100.0
        f_ax = QFont(self.font())
        f_ax.setFamily("JetBrains Mono")
        f_ax.setPointSizeF(8.0)
        p.setFont(f_ax)
        for i in range(4):
            frac = i / 3.0
            y = pad_t + gh * frac
            p.setPen(QPen(QColor(DIVIDER), 1, Qt.PenStyle.DotLine))
            p.drawLine(QPointF(pad_l, y), QPointF(pad_l + gw, y))
            p.setPen(QColor(SUBTLE))
            p.drawText(QRectF(4, y - 8, pad_l - 8, 16), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{mx * (1 - frac):.0f}")
        lx = pad_l
        for lbl, col, vals in self.series:
            qc = QColor(col)
            n = len(vals)
            if n == 1:
                y = pad_t + gh - (vals[0] / mx) * gh
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc)
                p.drawEllipse(QPointF(pad_l + gw / 2, y), 3.5, 3.5)
            else:
                pts = [
                    QPointF(pad_l + (i / (n - 1)) * gw, pad_t + gh - min(1.0, max(0.0, v / mx)) * gh)
                    for i, v in enumerate(vals)
                ]
                path = QPainterPath(pts[0])
                for pt in pts[1:]:
                    path.lineTo(pt)
                fill = QPainterPath(path)
                fill.lineTo(pad_l + gw, pad_t + gh)
                fill.lineTo(pad_l, pad_t + gh)
                fill.closeSubpath()
                g = QLinearGradient(0, pad_t, 0, pad_t + gh)
                c1, c2 = QColor(qc), QColor(qc)
                c1.setAlpha(36)
                c2.setAlpha(0)
                g.setColorAt(0, c1)
                g.setColorAt(1, c2)
                p.fillPath(fill, QBrush(g))
                p.setPen(QPen(qc, 2.0))
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.drawPath(path)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(qc)
                p.drawEllipse(pts[-1], 3.0, 3.0)
            p.setPen(qc)
            p.drawText(QRectF(lx, h - 22, 160, 18), Qt.AlignmentFlag.AlignLeft, f"■ {lbl}")
            lx += 148


class PeakCompareWidget(QFrame):
    """Visual current-vs-peak comparison bars matching TSX PerformancePage."""

    def __init__(self):
        super().__init__()
        self.setObjectName("card")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(16, 14, 16, 14)
        self.lay.setSpacing(10)
        hdr = QHBoxLayout()
        t = QLabel("Benchmark Performance vs Historical / Reference Peak")
        t.setObjectName("h2")
        self.sub = QLabel("Run any benchmark suite to compare live throughput against recorded peak baselines.")
        self.sub.setObjectName("muted")
        hdr.addWidget(t)
        hdr.addStretch(1)
        hdr.addWidget(self.sub)
        self.lay.addLayout(hdr)
        self.rows_box = QVBoxLayout()
        self.rows_box.setSpacing(8)
        self.lay.addLayout(self.rows_box)

    def set_results(self, results: list[dict], hist: list[dict] | None = None):
        while self.rows_box.count():
            item = self.rows_box.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                while item.layout().count():
                    sub_w = item.layout().takeAt(0).widget()
                    if sub_w:
                        sub_w.deleteLater()

        best_by_comp: dict[str, float] = {}
        for h in hist or []:
            c = h.get("component", "")
            sc = float(h.get("score") or 0)
            if sc > best_by_comp.get(c, 0.0):
                best_by_comp[c] = sc

        shown = 0
        for x in results:
            sc = float(x.get("score") or 0)
            if sc <= 0:
                continue
            comp = x.get("component", "")
            peak = max(sc, best_by_comp.get(comp, sc), float(x.get("previous_score") or 0), float(x.get("historical_avg") or 0))
            pct = min(100, int(round((sc / max(peak, 1e-6)) * 100)))
            st = _score_label(pct, invert=True)
            col = _status_color(st)

            row_w = QWidget()
            rv = QVBoxLayout(row_w)
            rv.setContentsMargins(0, 0, 0, 0)
            rv.setSpacing(4)
            top = QHBoxLayout()
            lbl = QLabel(comp)
            lbl.setStyleSheet(f"font-weight: 600; color: {TEXT}; font-size: 12px;")
            badge = StatusBadge(st)
            dp = x.get("delta_pct")
            dp_txt = f" ({'+' if dp >= 0 else ''}{dp}%)" if dp is not None else " (baseline)"
            val = QLabel(f"Current {sc} / Peak {peak:.1f} {x.get('unit', '')}{dp_txt}")
            val.setObjectName("mono_muted")
            top.addWidget(lbl)
            top.addWidget(badge)
            top.addStretch(1)
            top.addWidget(val)
            rv.addLayout(top)

            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(pct)
            bar.setTextVisible(False)
            bar.setStyleSheet(
                f"QProgressBar {{ background: {DIVIDER}; border-radius: 4px; min-height: 8px; max-height: 8px; }}"
                f"QProgressBar::chunk {{ background: {col}; border-radius: 4px; }}"
            )
            rv.addWidget(bar)
            self.rows_box.addWidget(row_w)
            shown += 1

        if shown == 0:
            empty = QLabel("No numeric benchmark runs recorded yet — click 'Run Benchmark Suite' to measure CPU, RAM, Storage & Network.")
            empty.setObjectName("muted")
            self.rows_box.addWidget(empty)
        else:
            self.sub.setText(f"{shown} subsystem comparison(s) vs recorded peak")


class SubsystemTile(QFrame):
    """Clickable 16-component health card matching TSX OverviewPage Subsystem Health Matrix."""
    selected = pyqtSignal(str)

    def __init__(self, name: str):
        super().__init__()
        self.comp_name = name
        self.setObjectName("subtile")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        v = QVBoxLayout(self)
        v.setContentsMargins(13, 11, 13, 11)
        v.setSpacing(6)

        top = QHBoxLayout()
        self.lbl_name = QLabel(name)
        self.lbl_name.setStyleSheet(f"font-weight: 600; font-size: 12px; color: {TEXT};")
        self.badge = StatusBadge("UNKNOWN")
        top.addWidget(self.lbl_name, 1)
        top.addWidget(self.badge)
        v.addLayout(top)

        mid = QHBoxLayout()
        self.lbl_score = QLabel("N/A")
        self.lbl_score.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 16px; font-weight: 700; color: {MUTED};")
        self.lbl_meta = QLabel("")
        self.lbl_meta.setObjectName("mono_muted")
        mid.addWidget(self.lbl_score)
        mid.addStretch(1)
        mid.addWidget(self.lbl_meta)
        v.addLayout(mid)

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        v.addWidget(self.bar)

        self.lbl_note = QLabel("Waiting for scan…")
        self.lbl_note.setObjectName("muted")
        self.lbl_note.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        v.addWidget(self.lbl_note)

    def update_comp(self, comp: dict):
        sc = comp.get("score")
        st = comp.get("status", "UNKNOWN")
        col = _status_color(st)
        self.badge.set_status(st)
        if sc is not None:
            self.lbl_score.setText(f"{sc:.0f}/100")
            self.lbl_score.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 16px; font-weight: 700; color: {col};")
            self.bar.setValue(int(round(sc)))
            self.bar.setStyleSheet(
                f"QProgressBar {{ background: {DIVIDER}; border-radius: 3px; min-height: 5px; max-height: 5px; }}"
                f"QProgressBar::chunk {{ background: {col}; border-radius: 3px; }}"
            )
            ew = comp.get("effective_weight", 0.0) * 100
            self.lbl_meta.setText(f"wt {ew:.0f}%")
        else:
            self.lbl_score.setText("N/A")
            self.lbl_score.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 16px; font-weight: 700; color: {SUBTLE};")
            self.bar.setValue(0)
            self.lbl_meta.setText("excluded")

        note = ""
        if comp.get("checks"):
            worst = max(comp["checks"], key=lambda x: x.get("points_deducted", 0))
            note = f"{worst.get('metric', '')}: {worst.get('value', '')}"
        elif comp.get("missing"):
            note = comp["missing"][0]
        self.lbl_note.setText((note or comp.get("confidence", ""))[:46])

    def mousePressEvent(self, e):
        self.selected.emit(self.comp_name)
        super().mousePressEvent(e)


class CacheTopoWidget(QWidget):
    """Visual representation of detected physical cores & L1/L2/L3 cache hierarchy."""

    def __init__(self):
        super().__init__()
        self.cores = 4
        self.caches: list[dict] = []
        self.setMinimumHeight(140)

    def set_data(self, cores: int, caches: list[dict]):
        self.cores = max(1, min(cores, 16))
        self.caches = caches
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        pad = 14
        slot_w = max(55.0, (w - pad * 2) / self.cores)
        l1_sz = next((c["size"] for c in self.caches if "L1" in c["level"]), "L1")
        l2_sz = next((c["size"] for c in self.caches if "L2" in c["level"]), "L2")
        l3_sz = next((c["size"] for c in self.caches if "L3" in c["level"]), "Shared L3")
        for i in range(self.cores):
            x = pad + i * slot_w + 4
            bw = slot_w - 8
            p.setPen(QPen(QColor(ACCENT), 1))
            p.setBrush(QColor(PANEL2))
            p.drawRoundedRect(QRectF(x, 12, bw, 36), 6, 6)
            p.setPen(QColor(TEXT))
            p.drawText(QRectF(x, 12, bw, 36), Qt.AlignmentFlag.AlignCenter, f"Core {i}\nL1: {l1_sz}")
            p.setPen(QPen(QColor(BLUE), 1))
            p.drawRoundedRect(QRectF(x, 54, bw, 24), 5, 5)
            p.setPen(QColor(MUTED))
            p.drawText(QRectF(x, 54, bw, 24), Qt.AlignmentFlag.AlignCenter, f"L2: {l2_sz}")
        p.setPen(QPen(QColor(PURPLE), 1.5))
        p.setBrush(QColor("#1A1830"))
        p.drawRoundedRect(QRectF(pad + 4, 88, w - pad * 2 - 8, 36), 8, 8)
        p.setPen(QColor(TEXT))
        p.drawText(QRectF(pad + 4, 88, w - pad * 2 - 8, 36), Qt.AlignmentFlag.AlignCenter,
                   f"Shared Last-Level Cache (L3): {l3_sz}  ·  Coherent Ring / Mesh Interconnect")


class BarChart(QWidget):
    def __init__(self):
        super().__init__()
        self.labels, self.values = [], []
        self.setMinimumHeight(180)

    def set(self, labels, values):
        self.labels, self.values = labels, values
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        n = len(self.values)
        if not n:
            return
        w, h = self.width(), self.height()
        mx = max(max(self.values), 3600)
        slot = w / n
        bw = min(slot * 0.52, 54)
        f = QFont(self.font())
        f.setPointSizeF(9.5)
        p.setFont(f)
        p.setPen(QPen(QColor(DIVIDER), 1, Qt.PenStyle.DotLine))
        for frac in (0.25, 0.55):
            y = h * frac
            p.drawLine(QPointF(10, y), QPointF(w - 10, y))
        for i, (lab, v) in enumerate(zip(self.labels, self.values)):
            x = i * slot + (slot - bw) / 2
            bh = (h - 52) * (v / mx)
            r = QRectF(x, h - 28 - bh, bw, max(bh, 3))
            g = QLinearGradient(0, r.top(), 0, r.bottom())
            g.setColorAt(0, QColor(ACCENT))
            g.setColorAt(1, QColor(BLUE))
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QBrush(g))
            p.drawRoundedRect(r, 5, 5)
            p.setPen(QColor(TEXT))
            p.drawText(QRectF(i * slot, r.top() - 20, slot, 18), Qt.AlignmentFlag.AlignCenter, f"{v / 3600:.1f}h")
            p.setPen(QColor(MUTED))
            p.drawText(QRectF(i * slot, h - 24, slot, 20), Qt.AlignmentFlag.AlignCenter, lab)


class Card(QFrame):
    clicked = pyqtSignal()

    def __init__(self, title, colors=None, fixed_max=None, clickable: bool = False, spark_height: int = 48):
        super().__init__()
        self.setObjectName("card")
        self.clickable = clickable
        if clickable:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        v = QVBoxLayout(self)
        v.setContentsMargins(16, 13, 16, 12)
        v.setSpacing(4)

        hdr = QHBoxLayout()
        self.t = QLabel(title)
        self.t.setObjectName("muted")
        self.badge_lbl = QLabel("")
        self.badge_lbl.setVisible(False)
        self.status_badge = StatusBadge("UNKNOWN")
        self.status_badge.setVisible(False)
        hdr.addWidget(self.t)
        hdr.addStretch(1)
        hdr.addWidget(self.badge_lbl)
        hdr.addWidget(self.status_badge)
        v.addLayout(hdr)

        self.v = QLabel("–")
        self.v.setObjectName("big")
        self.s = QLabel("")
        self.s.setObjectName("muted")
        self.s.setWordWrap(True)
        v.addWidget(self.v)
        v.addWidget(self.s)
        self.spark = Spark(colors, fixed_max=fixed_max, height=spark_height) if colors else None
        if self.spark:
            v.addSpacing(2)
            v.addWidget(self.spark)
        else:
            v.addStretch(1)

    def set_badge(self, text: str, color: str = BLUE):
        self.status_badge.setVisible(False)
        self.badge_lbl.setText(text)
        self.badge_lbl.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 11px; font-weight: 600; color: {color};")
        self.badge_lbl.setVisible(bool(text))

    def set_status(self, status: str, text: str | None = None):
        self.badge_lbl.setVisible(False)
        self.status_badge.set_status(status, text)
        self.status_badge.setVisible(True)

    def mousePressEvent(self, e):
        if self.clickable:
            self.clicked.emit()
        super().mousePressEvent(e)

    def set(self, value, sub=None, *push):
        self.v.setText(value)
        if sub is not None:
            self.s.setText(sub)
        if self.spark and push:
            self.spark.push(*push)


def framed(widget):
    f = QFrame()
    f.setObjectName("card")
    l = QVBoxLayout(f)
    l.setContentsMargins(10, 10, 10, 10)
    l.addWidget(widget)
    return f


def hline():
    line = QFrame()
    line.setObjectName("hline")
    return line


class NumItem(QTableWidgetItem):
    def __lt__(self, other):
        a, b = self.data(Qt.ItemDataRole.UserRole), other.data(Qt.ItemDataRole.UserRole)
        try:
            return a < b
        except TypeError:
            return self.text().lower() < other.text().lower()


class Table(QWidget):
    row_clicked = pyqtSignal(int)

    def __init__(self, headers, search=True, widths=None):
        super().__init__()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        top = QHBoxLayout()
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter records…")
        self.filter.textChanged.connect(self._apply_filter)
        self.count = QLabel("")
        self.count.setObjectName("mono_muted")
        top.addWidget(self.filter, 1)
        top.addWidget(self.count)
        self.filter.setVisible(search)
        lay.addLayout(top)
        self.t = QTableWidget(0, len(headers))
        self.t.setHorizontalHeaderLabels(headers)
        self.t.verticalHeader().setVisible(False)
        self.t.verticalHeader().setDefaultSectionSize(31)
        self.t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.t.setAlternatingRowColors(True)
        self.t.setShowGrid(False)
        self.t.setWordWrap(False)
        hdr = self.t.horizontalHeader()
        hdr.setStretchLastSection(True)
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setDefaultSectionSize(130)
        if widths:
            for i, w in enumerate(widths):
                if w:
                    self.t.setColumnWidth(i, w)
        self.t.setSortingEnabled(True)
        self.t.cellClicked.connect(lambda r, _c: self.row_clicked.emit(r))
        lay.addWidget(self.t, 1)

    def sort(self, col, desc=True):
        self.t.sortByColumn(col, Qt.SortOrder.DescendingOrder if desc else Qt.SortOrder.AscendingOrder)

    def set_rows(self, rows, levels=None, preserve_col: int | None = None):
        t = self.t
        vs = t.verticalScrollBar().value()
        saved_key = None
        if preserve_col is not None:
            cur_r = t.currentRow()
            if cur_r >= 0 and t.item(cur_r, preserve_col) is not None:
                saved_key = t.item(cur_r, preserve_col).text()
        t.setUpdatesEnabled(False)
        t.setSortingEnabled(False)
        try:
            t.setRowCount(len(rows))
            for r, row in enumerate(rows):
                lvl = levels[r] if levels and r < len(levels) else None
                for c, val in enumerate(row):
                    if isinstance(val, tuple):
                        disp, key = val
                    elif isinstance(val, bool):
                        disp, key = ("Yes" if val else "No"), int(val)
                    elif isinstance(val, int):
                        disp, key = str(val), val
                    elif isinstance(val, float):
                        disp, key = f"{val:.1f}", val
                    else:
                        disp = "" if val is None else str(val)
                        key = disp.lower()
                    it = NumItem(str(disp))
                    it.setData(Qt.ItemDataRole.UserRole, key)
                    it.setToolTip(str(disp))
                    if lvl:
                        it.setForeground(QColor(LEVEL.get(lvl, TEXT)))
                    t.setItem(r, c, it)
            t.setSortingEnabled(True)
            t.verticalScrollBar().setValue(vs)
            if saved_key is not None and preserve_col is not None:
                for r in range(t.rowCount()):
                    it = t.item(r, preserve_col)
                    if it is not None and it.text() == saved_key:
                        t.selectRow(r)
                        break
            if self.filter.text().strip():
                self._apply_filter()
            else:
                self.count.setText(f"{len(rows)} record(s)")
        finally:
            t.setUpdatesEnabled(True)

    def _apply_filter(self):
        q = self.filter.text().lower().strip()
        shown = 0
        for r in range(self.t.rowCount()):
            hit = not q or any(
                q in (self.t.item(r, c).text().lower() if self.t.item(r, c) else "")
                for c in range(self.t.columnCount())
            )
            if self.t.isRowHidden(r) != (not hit):
                self.t.setRowHidden(r, not hit)
            shown += hit
        self.count.setText(f"{shown} record(s)")

    def selected_row(self):
        items = self.t.selectedItems()
        r = items[0].row() if items else self.t.currentRow()
        if r < 0 or r >= self.t.rowCount():
            return None
        return [self.t.item(r, c).text() if self.t.item(r, c) else "" for c in range(self.t.columnCount())]


class KV(Table):
    def __init__(self):
        super().__init__(["Property", "Value"], search=False, widths=[265, 0])
        self.t.setSortingEnabled(False)
        self.t.horizontalHeader().setVisible(False)
        self.count.setVisible(False)

    def set(self, d: dict):
        self.t.setUpdatesEnabled(False)
        self.t.setSortingEnabled(False)
        try:
            self.t.setRowCount(len(d))
            for r, (k, v) in enumerate(d.items()):
                a, b = QTableWidgetItem(str(k)), QTableWidgetItem(str(v))
                a.setForeground(QColor(MUTED))
                b.setToolTip(str(v))
                self.t.setItem(r, 0, a)
                self.t.setItem(r, 1, b)
        finally:
            self.t.setUpdatesEnabled(True)


def scroll_wrap(inner):
    s = QScrollArea()
    s.setWidgetResizable(True)
    s.setFrameShape(QFrame.Shape.NoFrame)
    s.setWidget(inner)
    return s


class DisplayVisualTestDialog(QDialog):
    """Interactive visual test patterns for manual dead-pixel, gradient & uniformity checks."""

    PATTERNS = [
        ("Solid Red (Subpixel check)", "red"),
        ("Solid Green (Subpixel check)", "green"),
        ("Solid Blue (Subpixel check)", "blue"),
        ("Solid White (Backlight & dust/dead-dark check)", "white"),
        ("Solid Black (Backlight bleed & stuck-bright check)", "black"),
        ("Grayscale Gradient (Banding check)", "gradient"),
        ("Alignment Grid (Geometry & sharpness)", "grid"),
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Display Visual Test Pattern (Manual Inspection)")
        self.idx = 0
        self.showFullScreen()

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key.Key_Escape, Qt.Key.Key_Q):
            self.close()
        else:
            self.idx = (self.idx + 1) % len(self.PATTERNS)
            self.update()

    def mousePressEvent(self, _):
        self.idx = (self.idx + 1) % len(self.PATTERNS)
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        w, h = self.width(), self.height()
        label, mode = self.PATTERNS[self.idx]
        if mode == "red":
            p.fillRect(0, 0, w, h, QColor(255, 0, 0))
        elif mode == "green":
            p.fillRect(0, 0, w, h, QColor(0, 255, 0))
        elif mode == "blue":
            p.fillRect(0, 0, w, h, QColor(0, 0, 255))
        elif mode == "white":
            p.fillRect(0, 0, w, h, QColor(255, 255, 255))
        elif mode == "black":
            p.fillRect(0, 0, w, h, QColor(0, 0, 0))
        elif mode == "gradient":
            g = QLinearGradient(0, 0, w, 0)
            g.setColorAt(0, QColor(0, 0, 0))
            g.setColorAt(1, QColor(255, 255, 255))
            p.fillRect(0, 0, w, h, QBrush(g))
        elif mode == "grid":
            p.fillRect(0, 0, w, h, QColor(18, 20, 28))
            p.setPen(QPen(QColor(180, 195, 230), 1))
            for x in range(0, w, 40):
                p.drawLine(x, 0, x, h)
            for y in range(0, h, 40):
                p.drawLine(0, y, w, y)
        banner_bg = QColor(0, 0, 0, 185)
        p.fillRect(20, 20, min(680, w - 40), 54, banner_bg)
        p.setPen(QColor(255, 255, 255))
        p.drawText(
            QRectF(32, 26, min(656, w - 64), 44),
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
            f"Pattern {self.idx + 1}/{len(self.PATTERNS)}: {label}\n"
            "Click / Space = Next Pattern · Esc = Exit (Physical pixel defects require your eyes to verify)",
        )


# ----------------------------------------------------------------------------- base page
class Page(QWidget):
    title, icon, ttl = "Page", "•", 30

    def __init__(self, win):
        super().__init__()
        self.win = win
        self.last = 0.0
        self.outer = QVBoxLayout(self)
        self.outer.setContentsMargins(24, 18, 24, 16)
        self.outer.setSpacing(14)

    def head(self, title, sub, *buttons):
        row = QHBoxLayout()
        col = QVBoxLayout()
        col.setSpacing(2)
        a = QLabel(title)
        a.setObjectName("h1")
        b = QLabel(sub)
        b.setObjectName("muted")
        col.addWidget(a)
        col.addWidget(b)
        row.addLayout(col, 1)
        for btn in buttons:
            row.addWidget(btn)
        self.outer.addLayout(row)

    def button(self, text, slot, primary=False):
        b = QPushButton(text)
        if primary:
            b.setObjectName("primary")
        b.clicked.connect(slot)
        b.setCursor(Qt.CursorShape.PointingHandCursor)
        return b

    def refresh(self, done=None):
        if done:
            done()

    def load(self, fn, apply, done=None, on_error=None):
        def cb(payload):
            ok, res = payload
            try:
                if ok and res is not None:
                    apply(res)
                    self.last = time.time()
                elif not ok:
                    if hasattr(self.win, "status"):
                        self.win.status.setText(f"{self.title} scan error: {res}")
                    if on_error:
                        on_error(res)
            except Exception as exc:
                traceback.print_exc()
                if hasattr(self.win, "status"):
                    self.win.status.setText(f"{self.title} UI error: {exc}")
                if on_error:
                    on_error(str(exc))
            finally:
                if done:
                    done()
        bg_ex(fn, cb)

    def on_show(self):
        if time.time() - self.last > self.ttl:
            self.refresh()

    def on_sample(self, s):
        pass


# ----------------------------------------------------------------------------- pages
class DashboardPage(Page):
    title, icon, ttl = "Dashboard", "🏠", 10 ** 9

    def __init__(self, win):
        super().__init__(win)
        body = QWidget()
        v = QVBoxLayout(body)
        v.setContentsMargins(0, 0, 8, 0)
        v.setSpacing(16)

        # 1. Executive Row (3 cards matching TSX OverviewPage)
        exec_row = QHBoxLayout()
        exec_row.setSpacing(14)

        # Card 1: Overall PC Health
        c_h = QFrame(); c_h.setObjectName("card")
        hl = QHBoxLayout(c_h); hl.setContentsMargins(18, 16, 18, 16); hl.setSpacing(14)
        hl_left = QVBoxLayout(); hl_left.setSpacing(5)
        hl_t = QLabel("Overall PC Health"); hl_t.setObjectName("muted")
        score_r = QHBoxLayout(); score_r.setSpacing(6)
        self.lbl_health = QLabel("--"); self.lbl_health.setObjectName("kpi")
        lbl_100 = QLabel("/ 100"); lbl_100.setObjectName("mono_muted")
        score_r.addWidget(self.lbl_health); score_r.addWidget(lbl_100, 0, Qt.AlignmentFlag.AlignBottom); score_r.addStretch(1)
        self.badge_health = StatusBadge("UNKNOWN", "Evaluating")
        self.lbl_health_sub = QLabel("Weighted across 16 hardware & OS subsystems"); self_sub = self.lbl_health_sub
        self_sub.setObjectName("muted"); self_sub.setWordWrap(True)
        hl_left.addWidget(hl_t); hl_left.addLayout(score_r); hl_left.addWidget(self.badge_health); hl_left.addWidget(self_sub)
        self.r_health = Ring("Health", invert=True, clickable=True, size=94, compact=True)
        self.r_health.clicked.connect(lambda: win.go_to("Health Analysis"))
        hl.addLayout(hl_left, 1); hl.addWidget(self.r_health)
        exec_row.addWidget(c_h, 1)

        # Card 2: Overall Performance Rate
        c_p = QFrame(); c_p.setObjectName("card")
        pl = QHBoxLayout(c_p); pl.setContentsMargins(18, 16, 18, 16); pl.setSpacing(14)
        pl_left = QVBoxLayout(); pl_left.setSpacing(5)
        pl_t = QLabel("Overall Performance Rate"); pl_t.setObjectName("muted")
        self.lbl_perf = QLabel("--%"); self.lbl_perf.setObjectName("kpi")
        self.badge_perf = StatusBadge("UNKNOWN", "Evaluating")
        self.lbl_perf_sub = QLabel("Real-time compute, memory, thermal & I/O headroom")
        self.lbl_perf_sub.setObjectName("muted"); self.lbl_perf_sub.setWordWrap(True)
        pl_left.addWidget(pl_t); pl_left.addWidget(self.lbl_perf); pl_left.addWidget(self.badge_perf); pl_left.addWidget(self.lbl_perf_sub)
        self.r_perf = Ring("Perf Rate", invert=True, clickable=True, size=94, compact=True)
        self.r_perf.clicked.connect(lambda: win.go_to("Health Analysis"))
        pl.addLayout(pl_left, 1); pl.addWidget(self.r_perf)
        exec_row.addWidget(c_p, 1)

        # Card 3: Benchmark vs Current & Quick Actions
        c_b = QFrame(); c_b.setObjectName("card")
        bl = QVBoxLayout(c_b); bl.setContentsMargins(18, 16, 18, 16); bl.setSpacing(8)
        b_top = QHBoxLayout()
        bt = QLabel("Benchmark vs Current & Focus"); bt.setObjectName("muted")
        self.badge_bench = StatusBadge("UNKNOWN", "Baseline")
        b_top.addWidget(bt); b_top.addStretch(1); b_top.addWidget(self.badge_bench)
        bl.addLayout(b_top)
        self.lbl_bench = QLabel("Ready"); self.lbl_bench.setObjectName("kpi_md")
        self.lbl_bench_sub = QLabel("Scanning baseline & bottleneck telemetry…")
        self.lbl_bench_sub.setObjectName("muted"); self.lbl_bench_sub.setWordWrap(True)
        bl.addWidget(self.lbl_bench)
        bl.addWidget(self.lbl_bench_sub)
        bl.addStretch(1)
        bl.addWidget(hline())
        b_foot = QHBoxLayout()
        btn_explain = QPushButton("Explain Health →"); btn_explain.setObjectName("link")
        btn_explain.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_explain.clicked.connect(lambda: win.go_to("Health Analysis"))
        btn_bench = QPushButton("Benchmark Suite →"); btn_bench.setObjectName("link")
        btn_bench.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_bench.clicked.connect(lambda: win.go_to("Benchmarking"))
        b_foot.addWidget(btn_explain); b_foot.addStretch(1); b_foot.addWidget(btn_bench)
        bl.addLayout(b_foot)
        exec_row.addWidget(c_b, 1)
        v.addLayout(exec_row)

        # 2. Live Telemetry 4-Card Sparkline Row (CPU, Memory, Network Auto Kbps/Mbps, Disk I/O)
        live_grid = QGridLayout()
        live_grid.setSpacing(14)

        self.c_cpu = Card("CPU Load", (ACCENT,), fixed_max=100, spark_height=52)
        self.c_cpu.set_status("Good", "Live")

        # Custom Memory Allocation card matching TSX OverviewPage
        self.c_mem = QFrame(); self.c_mem.setObjectName("card")
        ml = QVBoxLayout(self.c_mem); ml.setContentsMargins(16, 13, 16, 12); ml.setSpacing(6)
        mh = QHBoxLayout()
        mt_lbl = QLabel("Memory Allocation"); mt_lbl.setObjectName("muted")
        self.mem_badge = StatusBadge("Good", "Nominal")
        mh.addWidget(mt_lbl); mh.addStretch(1); mh.addWidget(self.mem_badge)
        ml.addLayout(mh)
        mr = QHBoxLayout()
        self.lbl_mem_pct = QLabel("--%"); self.lbl_mem_pct.setObjectName("big")
        self.lbl_mem_gb = QLabel("-- / --"); self.lbl_mem_gb.setObjectName("mono_muted")
        mr.addWidget(self.lbl_mem_pct); mr.addStretch(1); mr.addWidget(self.lbl_mem_gb)
        ml.addLayout(mr)
        self.mem_bar = QProgressBar(); self.mem_bar.setRange(0, 100); self.mem_bar.setTextVisible(False)
        ml.addWidget(self.mem_bar)
        mf = QHBoxLayout()
        self.lbl_swap = QLabel("Swap --%"); self.lbl_swap.setObjectName("mono_muted")
        self.lbl_gpu_mini = QLabel("GPU --"); self.lbl_gpu_mini.setObjectName("mono_muted")
        mf.addWidget(self.lbl_swap); mf.addStretch(1); mf.addWidget(self.lbl_gpu_mini)
        ml.addLayout(mf)
        ml.addStretch(1)

        self.c_net = Card("Network Speed (Auto)", (BLUE, GREEN), spark_height=52)
        self.c_net.set_badge("bps", BLUE)

        self.c_io = Card("Disk I/O & Root", (PURPLE, ACCENT), spark_height=52)
        self.c_io.set_status("Good", "Root")

        for idx, wcard in enumerate((self.c_cpu, self.c_mem, self.c_net, self.c_io)):
            live_grid.addWidget(wcard, 0, idx)
            live_grid.setColumnStretch(idx, 1)
        v.addLayout(live_grid)

        # 3. 16-Subsystem Health Matrix Grid
        mat_hdr = QHBoxLayout()
        mat_t = QLabel("Subsystem Health Matrix"); mat_t.setObjectName("h2")
        mat_s = QLabel("Scale: Good · Fine · Ok · Worse · Critical · Click any card to inspect exact checks")
        mat_s.setObjectName("muted")
        mat_hdr.addWidget(mat_t); mat_hdr.addStretch(1); mat_hdr.addWidget(mat_s)
        v.addLayout(mat_hdr)

        self.matrix_grid = QGridLayout()
        self.matrix_grid.setSpacing(10)
        self.sub_tiles: dict[str, SubsystemTile] = {}
        v.addLayout(self.matrix_grid)

        # 4. Bottom Split: Live Environment (1/3) + Diagnostic Findings & Attention (2/3)
        bot = QHBoxLayout()
        bot.setSpacing(14)

        env_card = QFrame(); env_card.setObjectName("card")
        el = QVBoxLayout(env_card); el.setContentsMargins(16, 14, 16, 14); el.setSpacing(8)
        env_t = QLabel("Live Environment"); env_t.setObjectName("h2")
        el.addWidget(env_t)
        self.temp_spark = Spark((ORANGE,), fixed_max=110, height=40)
        el.addWidget(self.temp_spark)

        self.env_vals: dict[str, QLabel] = {}
        for key in ("Peak Sensor Temp", "System Uptime", "Load Average", "Primary Battery", "Cooling Fans", "Active Processes"):
            r_box = QHBoxLayout()
            k_lbl = QLabel(key); k_lbl.setObjectName("muted")
            v_lbl = QLabel("--"); v_lbl.setObjectName("mono")
            r_box.addWidget(k_lbl); r_box.addStretch(1); r_box.addWidget(v_lbl)
            el.addLayout(r_box)
            if key != "Active Processes":
                el.addWidget(hline())
            self.env_vals[key] = v_lbl
        el.addStretch(1)
        bot.addWidget(env_card, 1)

        self.find = QFrame(); self.find.setObjectName("card")
        self.find_l = QVBoxLayout(self.find)
        self.find_l.setContentsMargins(18, 14, 18, 14)
        self.find_l.setSpacing(8)
        fh = QHBoxLayout()
        ft = QLabel("Diagnostic Findings & Attention"); ft.setObjectName("h2")
        btn_sec = QPushButton("Security Audit →"); btn_sec.setObjectName("link")
        btn_sec.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_sec.clicked.connect(lambda: win.go_to("Security"))
        btn_diag = QPushButton("Diagnostic Center →"); btn_diag.setObjectName("link")
        btn_diag.setCursor(Qt.CursorShape.PointingHandCursor)
        btn_diag.clicked.connect(lambda: win.go_to("Diagnostic Center"))
        fh.addWidget(ft); fh.addStretch(1); fh.addWidget(btn_diag); fh.addWidget(btn_sec)
        self.find_l.addLayout(fh)
        self.find_items = QVBoxLayout()
        self.find_items.setSpacing(6)
        self.find_l.addLayout(self.find_items)
        self.find_items.addWidget(QLabel("Evaluating 16-component health baseline…"))
        self.find_l.addStretch(1)
        bot.addWidget(self.find, 2)

        v.addLayout(bot)
        v.addStretch(1)
        self.outer.addWidget(scroll_wrap(body), 1)

    def _open_component(self, name: str):
        ha = self.win.pages[self.win.page_index["Health Analysis"]]
        self.win.go_to("Health Analysis")
        ha.select_component(name)

    def set_health_report(self, rep: dict):
        oh = rep.get("overall_health")
        os_st = rep.get("overall_status", "UNKNOWN")
        op = rep.get("overall_performance")
        op_st = rep.get("performance_status", "UNKNOWN")

        self.lbl_health.setText(f"{oh:.0f}" if oh is not None else "--")
        self.badge_health.set_status(os_st)
        avail_cnt = sum(1 for c in rep.get("components", {}).values() if c.get("score") is not None)
        self.lbl_health_sub.setText(f"Weighted across {avail_cnt}/16 active subsystems ({rep.get('coverage_pct', 0):.0f}% weight)")
        self.r_health.set_value(oh, os_st, status=os_st)

        self.lbl_perf.setText(f"{op:.0f}%" if op is not None else "--%")
        self.badge_perf.set_status(op_st)
        self.r_perf.set_value(op, op_st, status=op_st)

        pb = rep.get("performance_breakdown", {})
        lb = pb.get("latest_benchmark")
        peak_b = pb.get("peak_benchmark")
        pct_b = pb.get("bench_vs_peak_pct")
        assess = rep.get("assessment", {})
        if lb:
            if pct_b is not None and peak_b:
                self.lbl_bench.setText(f"{lb['score']} {lb['unit']} ({pct_b:.0f}% peak)")
                self.badge_bench.set_status("Good" if pct_b >= 90 else ("Fine" if pct_b >= 75 else "Ok"), f"Peak {peak_b['score']}")
            else:
                self.lbl_bench.setText(f"{lb['score']} {lb['unit']}")
                self.badge_bench.set_status("Good", "Measured")
        else:
            self.lbl_bench.setText("Run Benchmark")
            self.badge_bench.set_status("Ok", "No Baseline")
        self.lbl_bench_sub.setText(f"First check: {assess.get('investigate_first', 'Nominal')}")

        # Update 16-subsystem matrix
        comps = rep.get("components", {})
        if not self.sub_tiles and comps:
            for idx, cname in enumerate(comps.keys()):
                tile = SubsystemTile(cname)
                tile.selected.connect(self._open_component)
                self.sub_tiles[cname] = tile
                self.matrix_grid.addWidget(tile, idx // 4, idx % 4)
        for cname, comp in comps.items():
            if cname in self.sub_tiles:
                self.sub_tiles[cname].update_comp(comp)

        # Update Findings
        while self.find_items.count():
            w = self.find_items.takeAt(0).widget()
            if w:
                w.deleteLater()

        summary = QLabel(
            f"<b>{html.escape(assess.get('is_healthy', ''))}</b><br>"
            f"<span style='color:{MUTED}'>First check: {html.escape(assess.get('investigate_first', ''))}</span>"
        )
        summary.setWordWrap(True)
        self.find_items.addWidget(summary)
        for line in assess.get("biggest_deductions", [])[:4]:
            l = QLabel(f"<span style='color:{AMBER}'>■</span> {html.escape(line)}")
            l.setWordWrap(True)
            self.find_items.addWidget(l)
        for f in rep.get("findings", [])[:5]:
            col = LEVEL.get(f["severity"], MUTED)
            l = QLabel(
                f"<span style='color:{col}; font-family:{MONO_FONT}; font-weight:700;'>[{f['severity']}]</span> "
                f"<b>{html.escape(f['title'])}</b> — "
                f"<span style='color:{MUTED}'>{html.escape(f.get('impact') or f.get('detail') or '')}</span>"
            )
            l.setWordWrap(True)
            self.find_items.addWidget(l)

    def set_health_error(self, err_msg: str):
        self.lbl_health.setText("--")
        self.badge_health.set_status("WARNING", "Scan Error")
        self.lbl_health_sub.setText(f"Health scan error: {err_msg}")
        self.lbl_perf.setText("--%")
        self.badge_perf.set_status("WARNING", "Scan Error")
        self.lbl_bench.setText("Retry Scan")
        self.lbl_bench_sub.setText("Click 'Run Full Scan' to retry evaluation.")

    def on_sample(self, s):
        cpu_st = _score_label(s["cpu"], invert=False)
        self.c_cpu.set_status(cpu_st)
        self.c_cpu.set(
            f"{s['cpu']:.1f}%",
            f"{s['freq']:.0f} MHz · Load {s['load'][0]:.2f}" if s["freq"] else f"{len(s['cores'])} cores · Load {s['load'][0]:.2f}",
            s["cpu"],
        )

        mem_st = _score_label(max(0.0, s["mem_pct"] - 15.0), invert=False)
        self.mem_badge.set_status(mem_st)
        self.lbl_mem_pct.setText(f"{s['mem_pct']:.1f}%")
        self.lbl_mem_gb.setText(f"{C.fmt_bytes(s['mem_used'])} / {C.fmt_bytes(s['mem_total'])}")
        self.mem_bar.setValue(int(round(s["mem_pct"])))
        self.lbl_swap.setText(f"Swap {s['swap_pct']:.0f}%")

        g = s["gpu"][0] if s["gpu"] else None
        if g and g.get("power_state") == "suspended":
            self.lbl_gpu_mini.setText("GPU Asleep")
        elif g and g.get("util") is not None:
            self.lbl_gpu_mini.setText(f"GPU {g['util']:.0f}%")
        else:
            self.lbl_gpu_mini.setText((g["name"][:14] if g else "GPU n/a"))

        self.c_net.set_badge(_bitrate_unit(max(s["down"], s["up"])), BLUE)
        self.c_net.set(
            f"↓ {C.fmt_bitrate(s['down'])}   ↑ {C.fmt_bitrate(s['up'])}",
            f"Bytes ↓ {C.fmt_rate(s['down'])} · Total ↓ {C.fmt_bytes(s['net_tot']['bytes_recv'])}",
            s["down"], s["up"],
        )

        disk_st = _score_label(max(0.0, s["disk_pct"] - 20.0), invert=False)
        self.c_io.set_status(disk_st, f"Root {s['disk_pct']:.0f}%")
        self.c_io.set(f"R {C.fmt_rate(s['disk_r'])}", f"W {C.fmt_rate(s['disk_w'])}", s["disk_r"], s["disk_w"])

        mt = s["max_temp"]
        self.temp_spark.push(mt or 0)
        self.env_vals["Peak Sensor Temp"].setText(f"{mt:.1f} °C" if mt is not None else "n/a")
        self.env_vals["System Uptime"].setText(C.fmt_duration(s["uptime"]))
        self.env_vals["Load Average"].setText(f"{s['load'][0]:.2f} · {s['load'][1]:.2f} · {s['load'][2]:.2f}")
        b = s["battery"][0] if s["battery"] else None
        per = s.get("periph") or []
        per_note = f" · {len(per)} wireless" if per else ""
        if b and b["capacity"] is not None:
            tl = f" · {b['time_h']:.1f}h" if b["time_h"] and b["status"] == "Discharging" else ""
            self.env_vals["Primary Battery"].setText(f"{b['capacity']:.0f}% ({b['status']}{tl}){per_note}")
        else:
            self.env_vals["Primary Battery"].setText(f"AC / Desktop{per_note}")
        rpms = [f["rpm"] for f in s["fans"]]
        self.env_vals["Cooling Fans"].setText(f"{max(rpms):.0f} RPM ({len(rpms)})" if rpms else "n/a")
        self.env_vals["Active Processes"].setText(str(s["procs"]))


class HealthAnalysisPage(Page):
    title, icon, ttl = "Health Analysis", "🩺", 45

    def __init__(self, win):
        super().__init__(win)
        self.report = None
        self.comp_names: list[str] = []
        self.head(
            "Explainable Health & Performance Analysis (16 Components)",
            "Transparent rule-by-rule scoring, normalized weights, physical-inspection disclosures & historical trends",
            self.button("Unlock Root Diagnostics", win.unlock_root),
            self.button("Recalculate Now", lambda: self.refresh(force=True), primary=True),
        )
        top = QHBoxLayout()
        self.r_health = Ring("Overall Health", invert=True)
        self.r_perf = Ring("Overall Performance", invert=True)
        self.c_conf = Card("Telemetry Confidence")
        self.c_trend = Card("Trend vs Previous")
        top.addWidget(framed(self.r_health))
        top.addWidget(framed(self.r_perf))
        top.addWidget(self.c_conf, 1)
        top.addWidget(self.c_trend, 1)
        self.outer.addLayout(top)

        tabs = QTabWidget()
        w1 = QWidget()
        l1 = QVBoxLayout(w1)
        l1.setContentsMargins(0, 0, 0, 0)
        self.comp_tbl = Table(
            ["Component", "Score", "Status", "Base Wt", "Effective Wt", "Deductions", "Confidence", "Physical Disclosure"],
            search=False, widths=[165, 80, 95, 75, 95, 85, 110, 0],
        )
        self.comp_tbl.row_clicked.connect(self._on_comp_click)
        l1.addWidget(self.comp_tbl, 3)

        ins_row = QHBoxLayout()
        self.ins_title = QLabel("Select a component above to inspect exact check rules, evidence, and acceptable ranges.")
        self.ins_title.setObjectName("h2")
        self.jump_btn = self.button("Open Source Page →", self._jump_source)
        self.jump_btn.setEnabled(False)
        ins_row.addWidget(self.ins_title, 1)
        ins_row.addWidget(self.jump_btn)
        l1.addLayout(ins_row)

        self.chk_tbl = Table(
            ["Metric", "Measured Value", "Acceptable Range", "Rule", "Awarded", "Deducted", "Status", "Type", "Reason / Evidence"],
            search=False, widths=[160, 115, 155, 165, 70, 70, 85, 85, 0],
        )
        l1.addWidget(self.chk_tbl, 2)
        tabs.addTab(w1, "16-Component Matrix && Rules")

        self.assess_kv = KV()
        tabs.addTab(self.assess_kv, "8-Point Assessment && Formula")

        self.perf_kv = KV()
        tabs.addTab(self.perf_kv, "Performance Breakdown")

        w4 = QWidget()
        l4 = QVBoxLayout(w4)
        l4.setContentsMargins(0, 0, 0, 0)
        win_bar = QHBoxLayout()
        self.h_win_combo = QComboBox()
        for lbl, key in (("Last 24 Hours", "h24"), ("Last 7 Days", "d7"), ("Last 30 Days", "d30"), ("All History", "all")):
            self.h_win_combo.addItem(lbl, key)
        self.h_win_combo.setCurrentIndex(2)
        self.h_win_combo.currentIndexChanged.connect(lambda *_: self._update_trend_chart())
        win_bar.addWidget(QLabel("Comparison window:"))
        win_bar.addWidget(self.h_win_combo)
        win_bar.addStretch(1)
        l4.addLayout(win_bar)
        self.h_chart = TrendChart("Recorded Health & Performance History")
        self.diff_kv = KV()
        l4.addWidget(framed(self.h_chart))
        l4.addWidget(self.diff_kv, 1)
        tabs.addTab(w4, "Trend && Snapshot Diff")

        self.outer.addWidget(tabs, 1)

    def select_component(self, name: str):
        self._show_comp(name)
        for r in range(self.comp_tbl.t.rowCount()):
            it = self.comp_tbl.t.item(r, 0)
            if it and it.text() == name:
                self.comp_tbl.t.selectRow(r)
                break

    def refresh(self, done=None, force: bool = False):
        def apply(rep):
            self.report = rep
            self.r_health.set_value(rep["overall_health"], rep["overall_status"], status=rep["overall_status"])
            self.r_perf.set_value(rep["overall_performance"], rep["performance_status"], status=rep["performance_status"])
            self.c_conf.set(rep["confidence_label"], f"{rep['coverage_pct']:.0f}% component weight coverage")

            tr = rep.get("trend", {})
            prev = tr.get("previous")
            if prev and prev.get("overall_health") is not None and rep.get("overall_health") is not None:
                diff = round(rep["overall_health"] - prev["overall_health"], 1)
                self.c_trend.set(f"{'+' if diff >= 0 else ''}{diff} pts", f"prev: {prev['overall_health']}/100")
            else:
                self.c_trend.set("Baseline", "First recorded snapshot")

            rows, lv = [], []
            self.comp_names = []
            for name, c in rep["components"].items():
                self.comp_names.append(name)
                sc = f"{c['score']:.1f}%" if c["score"] is not None else "N/A"
                ew = f"{c['effective_weight'] * 100:.1f}%" if c["score"] is not None else "excluded"
                rows.append([
                    name, (sc, c["score"] if c["score"] is not None else -1), c["status"],
                    f"{c['base_weight'] * 100:.0f}%", ew,
                    f"-{c['total_deducted']:.1f}", c["confidence"], c.get("physical_notes") or "—",
                ])
                lv.append(c["status"])
            self.comp_tbl.set_rows(rows, lv)
            if self.comp_names:
                self._show_comp(self.comp_names[0])

            a = rep["assessment"]
            formula = " + ".join(
                f"({c['score']:.0f} × {c['effective_weight']:.2f})"
                for c in rep["components"].values() if c["score"] is not None
            ) or "No active components"
            cphys = a.get("cooling_physical_assessment", {})
            self.assess_kv.set({
                "1. Overall Health": a["is_healthy"],
                "2. Important Problems": " | ".join(a["important_problems"]),
                "3. Operating Normally": a["normal_components"],
                "4. Needs Attention": a["attention_components"],
                "5. Biggest Score Deductions": " | ".join(a["biggest_deductions"]),
                "6. Cooling Physical Assessment": f"{cphys.get('condition', '')} — {cphys.get('explanation', '')}",
                "7. Trend vs History": a["trend_summary"],
                "8. Investigate First": a["investigate_first"],
                "9. Actionable Recommendations": " | ".join(a["recommendations"]),
                "Exact Scoring Formula": f"Overall = {formula} = {rep['overall_health']}/100",
                "Missing Data Policy": "Unavailable sensors/components receive UNKNOWN and are excluded from the denominator rather than defaulting to 100.",
            })

            pb = rep["performance_breakdown"]
            lb = pb.get("latest_benchmark")
            pk_b = pb.get("peak_benchmark")
            pct_pk = pb.get("bench_vs_peak_pct")
            bench_txt = f"{lb['score']} {lb['unit']}" if lb else "Run Benchmark suite to record baseline"
            if lb and pk_b and pct_pk is not None:
                bench_txt += f" ({pct_pk:.1f}% of {pk_b['score']} peak)"
            self.perf_kv.set({
                "Overall Performance Score": f"{rep['overall_performance']}/100 ({rep['performance_status']})",
                "CPU Headroom (35% weight)": f"{pb['cpu_headroom']}/100",
                "Memory Headroom (30% weight)": f"{pb['memory_headroom']}/100",
                "I/O Wait Headroom (20% weight)": f"{pb['io_headroom']}/100",
                "Thermal Headroom (15% weight)": f"{pb['thermal_headroom']}/100",
                "Latest CPU Benchmark": bench_txt,
                "Separation Principle": pb["explanation"],
            })

            self._update_trend_chart()
            self.diff_kv.set({
                "Snapshots (24h / 7d / 30d / All)": f"{len(tr.get('h24', []))} / {len(tr.get('d7', []))} / {len(tr.get('d30', []))} / {len(tr.get('all', []))}",
                "Newly Detected Issues": ", ".join(tr.get("newly_detected", [])) or "None",
                "Resolved Issues": ", ".join(tr.get("resolved", [])) or "None",
                "Persistent Issues": ", ".join(tr.get("persistent", [])) or "None",
            })
            self.win.set_health_report(rep)

        def on_err(err):
            self.c_conf.set("Scan Error", str(err)[:80])
            self.win.side_health_badge.set_status("WARNING", "Error")
            self.win.pages[0].set_health_error(str(err))

        self.load(lambda: H.evaluate_all(allow_prompt=False, force=force), apply, done, on_error=on_err)

    def _update_trend_chart(self):
        if not self.report:
            return
        tr = self.report.get("trend", {})
        key = self.h_win_combo.currentData() or "d30"
        pts = tr.get(key) or tr.get("d30") or tr.get("h24") or []
        self.h_chart.set_series([
            ("Overall Health", GREEN, [p["health"] for p in pts if p.get("health") is not None]),
            ("Performance", BLUE, [p["perf"] for p in pts if p.get("perf") is not None]),
        ])

    def _on_comp_click(self, row: int):
        item = self.comp_tbl.t.item(row, 0)
        if item:
            self._show_comp(item.text())

    def _show_comp(self, name: str):
        if not self.report or name not in self.report["components"]:
            return
        c = self.report["components"][name]
        self._selected_target = c.get("target_page", "Dashboard")
        self.jump_btn.setEnabled(True)
        self.jump_btn.setText(f"Inspect in {self._selected_target} →")
        sc = f"{c['score']:.1f}/100" if c["score"] is not None else "UNKNOWN"
        self.ins_title.setText(f"{name}: {sc} ({c['status']})")
        rows, lv = [], []
        for chk in c["checks"]:
            rows.append([
                chk["metric"], chk["value"], chk["acceptable_range"], chk["rule"],
                f"+{chk['points_awarded']}", f"-{chk['points_deducted']}", chk["status"],
                chk.get("measurement_type", "Measured"),
                f"{chk['deduction_reason']} ({chk['evidence']})",
            ])
            lv.append(chk["status"])
        if not rows and c.get("missing"):
            rows.append(["Unavailable", "—", "—", "Excluded from weighted denominator", "0", "0", "UNKNOWN", "Unavailable", "; ".join(c["missing"])])
            lv.append("UNKNOWN")
        self.chk_tbl.set_rows(rows, lv)

    def _jump_source(self):
        if hasattr(self, "_selected_target"):
            self.win.go_to(self._selected_target)


class HardwarePage(Page):
    title, icon, ttl = "Hardware", "🖥", 600

    def __init__(self, win):
        super().__init__(win)
        self.head(
            "Hardware, Displays & Peripherals",
            "Machine, BIOS, CPU, Integrated/Discrete GPU, Displays/EDID, Peripherals, PCI and USB devices",
            self.button("Launch Display Visual Test", self._open_visual_test),
            self.button("Rescan", self.refresh),
        )
        tabs = QTabWidget()
        self.sys, self.cpu = KV(), KV()
        self.gpu = Table(["Slot", "Role", "Class", "Vendor", "Device", "Driver", "Power State", "Current Link", "Max Link"],
                         search=False, widths=[105, 145, 150, 130, 210, 85, 90, 95, 0])
        self.disp = Table(["Connector", "Driver", "Manufacturer", "Model", "Resolution", "Refresh (Hz)", "BPC", "Phys Size", "DPMS", "Note"],
                          search=False, widths=[95, 75, 90, 150, 105, 80, 50, 85, 60, 0])
        self.periph = Table(["Category", "Name", "ID", "Bus", "Status", "Notes"],
                            widths=[115, 220, 120, 110, 130, 0])
        self.pci = Table(["Slot", "Class", "Vendor", "Device"], widths=[90, 240, 220, 0])
        self.usb = Table(["Bus", "Device", "ID", "Description"], widths=[60, 80, 120, 0])
        for w, n in (
            (self.sys, "System & BIOS"), (self.cpu, "CPU & Memory"), (self.gpu, "Graphics (iGPU/dGPU)"),
            (self.disp, "Displays & EDID"), (self.periph, "Peripherals (Audio/Cam/BT/Printer)"),
            (self.pci, "PCI devices"), (self.usb, "USB devices"),
        ):
            tabs.addTab(w, n)
        self.outer.addWidget(tabs, 1)

    def _open_visual_test(self):
        dlg = DisplayVisualTestDialog(self)
        dlg.exec()

    def refresh(self, done=None):
        def work():
            return {
                "sys": C.system_info(), "cpu": C.cpu_info(), "gpu": C.gpu_static(),
                "disp": C.displays(), "periph": C.peripherals_inventory(),
                "pci": C.pci_devices(), "usb": C.usb_devices(),
            }

        def apply(r):
            self.sys.set(r["sys"])
            self.cpu.set(r["cpu"])
            self.gpu.set_rows([[
                g["Slot"], g.get("Role", "GPU"), g["Class"], g["Vendor"], g["Device"],
                g["Driver"], g["PowerState"], g["PCIeLink"], g.get("MaxPCIeLink", "integrated"),
            ] for g in r["gpu"]])
            self.disp.set_rows([[
                d["connector"], d["gpu_driver"], d["manufacturer"], d["model"],
                d["resolution"], d["refresh_hz"] or "-", d["bpc"] or "-",
                d.get("physical_size", "n/a"), d["dpms"], d["note"],
            ] for d in r["disp"]])
            self.periph.set_rows([[p["kind"], p["name"], p["id"], p["bus"], p["status"], p["notes"]] for p in r["periph"]])
            self.pci.set_rows(r["pci"])
            self.usb.set_rows(r["usb"])
        self.load(work, apply, done)


class ArchitecturePage(Page):
    title, icon, ttl = "Hardware Architecture", "🧬", 300

    def __init__(self, win):
        super().__init__(win)
        self.head(
            "Low-Level Hardware Architecture",
            "12 architectural & microarchitectural subsystems — real OS telemetry vs documented ISA specs",
            self.button("Unlock PMU / DMI", win.unlock_root),
            self.button("Refresh", self.refresh),
        )
        tabs = QTabWidget()

        w1 = QWidget()
        l1 = QVBoxLayout(w1)
        l1.setContentsMargins(0, 0, 0, 0)
        self.cpu_kv = KV()
        self.cstates_tbl = Table(["State", "Name", "Description", "Latency µs", "Usage", "Disabled"],
                                 search=False, widths=[80, 100, 260, 100, 110, 0])
        l1.addWidget(self.cpu_kv, 1)
        l1.addWidget(self.cstates_tbl, 1)
        tabs.addTab(w1, "1. CPU Arch")

        w2 = QWidget()
        l2 = QVBoxLayout(w2)
        l2.setContentsMargins(0, 0, 0, 0)
        self.reg_note = QLabel("")
        self.reg_note.setObjectName("muted")
        self.reg_note.setWordWrap(True)
        self.isa_kv = KV()
        self.reg_tbl = Table(["Register Group", "Width", "Registers", "Role"], search=False, widths=[190, 120, 250, 0])
        l2.addWidget(self.reg_note)
        l2.addWidget(self.isa_kv, 1)
        l2.addWidget(self.reg_tbl, 1)
        tabs.addTab(w2, "2. Registers && ISA")

        w3 = QWidget()
        l3 = QVBoxLayout(w3)
        l3.setContentsMargins(0, 0, 0, 0)
        self.alu_note = QLabel("")
        self.alu_note.setObjectName("muted")
        self.alu_note.setWordWrap(True)
        self.alu_kv = KV()
        l3.addWidget(self.alu_note)
        l3.addWidget(self.alu_kv, 1)
        tabs.addTab(w3, "3. ALU, FPU && BIU")

        w4 = QWidget()
        l4 = QVBoxLayout(w4)
        l4.setContentsMargins(0, 0, 0, 0)
        self.cache_viz = CacheTopoWidget()
        self.cache_tbl = Table(["Level", "Size", "Line Size", "Associativity", "Sets", "Shared CPUs", "Policy"],
                               search=False, widths=[130, 90, 90, 110, 90, 110, 0])
        l4.addWidget(framed(self.cache_viz))
        l4.addWidget(self.cache_tbl, 1)
        tabs.addTab(w4, "4. Cache Hierarchy")

        self.mc_kv = KV()
        tabs.addTab(self.mc_kv, "5. Memory Controller && ECC")

        w6 = QWidget()
        l6 = QVBoxLayout(w6)
        l6.setContentsMargins(0, 0, 0, 0)
        self.ram_kv = KV()
        self.dimm_tbl = Table(["Locator", "Bank", "Size", "Type", "Rated Speed", "Configured", "Manufacturer", "Part Number", "Serial"],
                              search=False, widths=[95, 95, 85, 75, 95, 95, 120, 145, 0])
        l6.addWidget(self.ram_kv, 1)
        l6.addWidget(self.dimm_tbl, 2)
        tabs.addTab(w6, "6. RAM && Channels")

        self.bus_kv = KV()
        tabs.addTab(self.bus_kv, "7. System Buses && SATA")

        self.pcie_tbl = Table(["BDF", "Class", "Device", "Driver", "Power", "Current Link", "Max Link", "Link Status"],
                              widths=[110, 160, 220, 100, 90, 120, 120, 0])
        tabs.addTab(self.pcie_tbl, "8. PCIe Topology")

        self.usb_tbl = Table(["Node", "Bus", "Dev", "VID:PID", "Product", "USB Ver", "Speed Mbps", "Max Power"],
                             widths=[90, 55, 55, 100, 260, 80, 95, 0])
        tabs.addTab(self.usb_tbl, "9. USB Topology")

        w10 = QWidget()
        l10 = QVBoxLayout(w10)
        l10.setContentsMargins(0, 0, 0, 0)
        self.irq_tbl = Table(["IRQ", "Total Fires", "Description"], widths=[80, 130, 0])
        self.ioq_tbl = Table(["Block Device", "Scheduler", "Media", "Queue Depth"], search=False, widths=[120, 220, 120, 0])
        l10.addWidget(self.irq_tbl, 2)
        l10.addWidget(self.ioq_tbl, 1)
        tabs.addTab(w10, "10. Interrupts && I/O")

        self.gpu_arch_tbl = Table(["Adapter", "Driver", "Power State", "VRAM", "Core Clock", "Mem Clock", "Note"],
                                  search=False, widths=[200, 90, 110, 150, 95, 95, 0])
        tabs.addTab(self.gpu_arch_tbl, "11. GPU Arch")

        w12 = QWidget()
        l12 = QVBoxLayout(w12)
        l12.setContentsMargins(0, 0, 0, 0)
        self.pmu_kv = KV()
        self.pmu_tbl = Table(["PMU Event", "Count", "Notes"], search=False, widths=[260, 140, 0])
        l12.addWidget(self.pmu_kv, 1)
        l12.addWidget(self.pmu_tbl, 1)
        tabs.addTab(w12, "12. HW PMU Counters")

        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {
                "micro": A.cpu_microarchitecture(),
                "reg": A.registers_and_isa(),
                "alu": A.alu_and_execution_units(),
                "cache": A.cache_hierarchy(),
                "psi": C.memory_pressure_psi(),
                "ram": C.ram_modules(allow_prompt=False),
                "buses": A.system_buses_summary(),
                "pcie": A.pcie_topology(),
                "usb": A.usb_topology(),
                "irq": A.interrupts_and_io(),
                "gpu_s": C.gpu_static(),
                "gpu_l": C.gpu_live(wake_sleeping=False),
                "pmu": A.hardware_pmu_counters(allow_prompt=False),
                "benches": T.query_benchmarks(10),
            }

        def apply(r):
            m = r["micro"]
            vulns = m.get("vulnerabilities") or []
            unmit = sum(1 for v in vulns if v["vulnerable"])
            self.cpu_kv.set({
                "Vendor / Model": f"{m['vendor']} · {m['model_name']}",
                "Microarchitecture": m["microarchitecture"],
                "CPUID Family / Model / Stepping": f"{m['family']} / 0x{m['model'] or 0:02X} / {m['stepping']}",
                "Microcode Revision": m.get("microcode", "Unknown"),
                "Topology": f"{m['sockets']} socket(s), {m['physical_cores']} core(s), {m['logical_processors']} logical CPUs (SMT={'On' if m['smt_enabled'] else 'Off'})",
                "Core Architecture": m.get("hybrid_topology", "Homogeneous"),
                "Governor / Driver": f"{m['scaling_governor']} / {m['scaling_driver']}",
                "Turbo Boost": m["turbo_boost"],
                "Virtualization": m["virtualization"],
                "Package Power (RAPL)": f"{m['package_power_w']} W" if m["package_power_w"] is not None else "Requires root RAPL read",
                "Throttling": f"Pkg={m['throttling']['package_throttle_count']}, Cores={m['throttling']['core_throttle_count']}",
                "CPU Mitigations": f"{len(vulns)} audited ({unmit} incomplete/vulnerable)" if vulns else "Not exposed",
                "Source Disclosure": m["source_note"],
            })
            self.cstates_tbl.set_rows([[c["state"], c["name"], c["desc"], c["latency_us"] or 0, c["usage_count"] or 0, c["disabled"]] for c in m["cstates"]])

            reg = r["reg"]
            self.reg_note.setText(reg["disclosure"])
            isa_d = {
                "Target Architecture": reg["architecture"],
                "Max SIMD Vector Width": reg["simd_width"],
                "MSR Kernel Module (/dev/cpu/0/msr)": "Loaded" if reg["msr_module_loaded"] else "Not loaded",
            }
            for grp, fl in reg["isa_groups"].items():
                isa_d[grp] = ", ".join(fl) or "none detected"
            self.isa_kv.set(isa_d)
            self.reg_tbl.set_rows([[x["group"], x["width"], x["registers"], x["explanation"]] for x in reg["registers"]])

            alu = r["alu"]
            self.alu_note.setText(alu["measured_vs_static_note"])
            self.alu_kv.set({"Microarchitecture": alu["microarchitecture"], **alu["alu_fpu_biu"]})

            self.cache_viz.set_data(m["physical_cores"], r["cache"])
            self.cache_tbl.set_rows([[c["level"], c["size"], c["line_size"], c["associativity"], c["sets"], c["shared_cpus"], c["write_policy"]] for c in r["cache"]])

            ed = r["ram"].get("edac", {})
            mc_d = {
                "NUMA Nodes": ", ".join(f"{n['node']} ({n['cpulist']})" for n in m["numa_nodes"]) or "Single UMA node",
                "EDAC ECC Telemetry": ed.get("note", "Unavailable"),
                "ECC Corrected / Uncorrected": f"{ed.get('ce_total', 0)} / {ed.get('ue_total', 0)}" if ed.get("supported") else "Non-ECC or unexposed",
            }
            if r["psi"]:
                mc_d["Memory PSI (some avg10/60/300)"] = str(r["psi"].get("some", {}))
                mc_d["Memory PSI (full avg10/60/300)"] = str(r["psi"].get("full", {}))
            else:
                mc_d["Memory PSI"] = "/proc/pressure/memory not exposed on this kernel"
            vm = psutil.virtual_memory()
            mc_d["Physical RAM"] = f"{C.fmt_bytes(vm.total)} total · {C.fmt_bytes(vm.available)} available"
            self.mc_kv.set(mc_d)

            ram = r["ram"]
            ram_bench = next((b for b in r["benches"] if "RAM" in b["component"]), None)
            self.ram_kv.set({
                "DMI RAM Access": "Verified" if ram["available"] else ram["reason"],
                "ECC Support": ram["ecc"],
                "Channel Mode": ram["channels_hint"],
                "Latest RAM Benchmark": f"{ram_bench['score']} {ram_bench['unit']}" if ram_bench else "Run RAM benchmark to measure",
            })
            self.dimm_tbl.set_rows([[
                s["locator"], s["bank"], s["size"], s["type"],
                s.get("rated_speed", s["speed"]), s["speed"],
                s["manufacturer"], s["part_number"], s["serial"],
            ] for s in ram["slots"]])

            bs = r["buses"]
            self.bus_kv.set({
                "PCIe Functions Detected": bs["pcie_count"],
                "USB Devices Detected": bs["usb_count"],
                "SATA Link Speeds": ", ".join(f"{x['link']}={x['speed']}" for x in bs.get("sata_links", [])) or "None / NVMe only",
                "NVMe Controllers": ", ".join(f"{x['ctrl']} ({x['model']})" for x in bs["nvme_controllers"]) or "None",
                "I2C / SMBus Buses": ", ".join(bs["i2c_smbus"]) or "None",
                "SPI Devices": ", ".join(bs["spi_devices"]) or "None",
                "Thunderbolt Devices": ", ".join(bs["thunderbolt_devices"]) or "None",
            })
            self.pcie_tbl.set_rows(
                [[p["bdf"], p["class"], p["device"], p["driver"], p["power_state"], p["current_link"], p["max_link"], p["bottleneck_warning"]] for p in r["pcie"]],
                ["WARNING" if p["bottleneck_warning"] != "Optimal" else None for p in r["pcie"]],
            )
            self.usb_tbl.set_rows([[u["node"], u["bus"], u["dev"], u["vid_pid"], u["product"], u["version"], u["speed_mbps"], u["max_power"]] for u in r["usb"]])
            self.irq_tbl.set_rows([[x["irq"], (f"{x['total']:,}", x["total"]), x["desc"]] for x in r["irq"]["top_interrupts"]])
            self.ioq_tbl.set_rows([[q["device"], q["scheduler"], q["rotational"], q["nr_requests"]] for q in r["irq"]["block_queues"]])

            gpu_rows = []
            for g in r["gpu_l"]:
                vram = f"{C.fmt_bytes(g['mem_used'])} / {C.fmt_bytes(g['mem_total'])}" if g.get("mem_total") else "Shared / n/a"
                gpu_rows.append([g["name"], g["driver"], g["power_state"], vram,
                                 f"{g['clock']:.0f} MHz" if g.get("clock") else "-",
                                 f"{g['mem_clock']:.0f} MHz" if g.get("mem_clock") else "-", g.get("note", "")])
            for g in r["gpu_s"]:
                if not any(g["Driver"] in row[1] for row in gpu_rows):
                    gpu_rows.append([g["Device"], g["Driver"], g["PowerState"], "-", g["PCIeLink"], "-", "Static PCI listing"])
            self.gpu_arch_tbl.set_rows(gpu_rows)

            pmu = r["pmu"]
            self.pmu_kv.set({
                "Kernel perf_event_paranoid": pmu["perf_event_paranoid"],
                "PMU Counter Status": "Available" if pmu["available"] else "Unavailable / Restricted",
                "Notes": pmu["reason"],
            })
            self.pmu_tbl.set_rows([[e["event"], (f"{e['count']:,}", e["count"]), e["note"]] for e in pmu["events"]])

        self.load(work, apply, done)


class SensorsPage(Page):
    title, icon, ttl = "Sensors", "🌡", 10 ** 9

    def __init__(self, win):
        super().__init__(win)
        self.head("Sensors, Thermals & Live CPU Telemetry",
                  "Live multi-series thermal/CPU charts, 24h min/avg/max temps, fans, per-core bars & sleep-safe GPU metrics")
        row = QHBoxLayout()
        self.c_hot = Card("Hottest sensor", (ORANGE,), fixed_max=110)
        self.c_freq = Card("CPU frequency", (ACCENT,))
        self.c_fan = Card("Fastest fan")
        for c in (self.c_hot, self.c_freq, self.c_fan):
            row.addWidget(c)
        self.outer.addLayout(row)

        self.live_chart = LiveMultiChart(
            "Live CPU Load & Peak Thermal Curve",
            [("CPU Load", ACCENT, "%"), ("Peak Temp", ORANGE, "°C"), ("Memory", BLUE, "%")],
            fixed_max=110.0,
        )
        self.outer.addWidget(framed(self.live_chart))

        tabs = QTabWidget()
        self.temps = Table(["Chip", "Sensor", "Current", "24h Min", "24h Avg", "24h Max", "High", "Crit", "Status"],
                           widths=[140, 170, 85, 80, 80, 80, 75, 75, 0])
        self.fans = Table(["Chip", "Fan", "Speed (RPM)"], search=False, widths=[200, 200, 0])
        self.gpus = Table(["GPU", "State", "Load", "VRAM", "Temp", "Power", "Clock", "Note"],
                          search=False, widths=[210, 90, 75, 145, 75, 75, 85, 0])
        self.mb_tbl = Table(["Domain", "Sensor / Zone", "Reading", "Detail"], widths=[130, 200, 120, 0])

        cores_tab = QWidget()
        ct_l = QVBoxLayout(cores_tab)
        ct_l.setContentsMargins(0, 4, 0, 0)
        ct_l.setSpacing(10)

        # 4-cell CPU User / Kernel Sys / I/O Wait / Idle breakdown matching TSX PerformancePage
        split_card = QFrame(); split_card.setObjectName("inset")
        sp_grid = QGridLayout(split_card); sp_grid.setContentsMargins(14, 10, 14, 10)
        self.cpu_split_lbls: dict[str, QLabel] = {}
        for col_i, (title, color) in enumerate((("User", TEXT), ("Kernel Sys", BLUE), ("I/O Wait", AMBER), ("Idle", GREEN))):
            t_lbl = QLabel(title); t_lbl.setObjectName("muted"); t_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            v_lbl = QLabel("0.0%"); v_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            v_lbl.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 15px; font-weight: 700; color: {color};")
            sp_grid.addWidget(t_lbl, 0, col_i)
            sp_grid.addWidget(v_lbl, 1, col_i)
            self.cpu_split_lbls[title] = v_lbl
        ct_l.addWidget(split_card)

        cores_w = QWidget()
        self.cores_l = QGridLayout(cores_w)
        self.cores_l.setSpacing(8)
        self.core_bars = []
        ct_l.addWidget(scroll_wrap(cores_w), 1)

        tabs.addTab(self.temps, "Temperatures")
        tabs.addTab(self.fans, "Fans")
        tabs.addTab(self.gpus, "GPU (Sleep-Safe)")
        tabs.addTab(self.mb_tbl, "Motherboard Voltages && Thermal Zones")
        tabs.addTab(cores_tab, "CPU Cores && Time Split")
        self.outer.addWidget(tabs, 1)
        self._hist_cache = {}
        self._last_hist = 0.0

    def refresh(self, done=None):
        def apply(mb):
            rows = []
            for v in mb.get("voltages", []):
                rows.append(["Voltage Rail", f"{v['chip']}: {v['label']}", f"{v['volts']} V", "hwmon"])
            for z in mb.get("thermal_zones", []):
                trips = z.get("trips") or "none"
                if isinstance(trips, list):
                    trips = ", ".join(str(x) for x in trips) or "none"
                rows.append(["ACPI Thermal Zone", f"{z['zone']} ({z['type']})", f"{z['temp_c']} °C", f"trips: {trips}"])
            for c in mb.get("cooling_devices", []):
                rows.append(["Cooling Device", c["type"], f"state {c['cur_state']}/{c['max_state']}", c["device"]])
            if not rows:
                rows.append(["Info", "Voltage / Board Sensors", "Not exposed", mb.get("limitation_note", "")])
            self.mb_tbl.set_rows(rows)
        self.load(C.motherboard_telemetry, apply, done)

    def on_sample(self, s):
        mt = s["max_temp"]
        self.live_chart.push(s["cpu"], mt or 0.0, s["mem_pct"])
        self.c_hot.set(f"{mt:.0f} °C" if mt else "n/a", "no temperature sensors exposed" if not mt else "", mt or 0)
        self.c_freq.set(f"{s['freq']:.0f} MHz" if s["freq"] else "n/a", "", s["freq"] or 0)
        rp = [f["rpm"] for f in s["fans"]]
        self.c_fan.set(f"{max(rp):.0f} RPM" if rp else "n/a",
                       "" if rp else "Fan RPM only shown if exposed (e.g. dell_smm)", max(rp) if rp else 0)

        self.cpu_split_lbls["User"].setText(f"{s.get('cpu_user', 0.0):.1f}%")
        self.cpu_split_lbls["Kernel Sys"].setText(f"{s.get('cpu_sys', 0.0):.1f}%")
        self.cpu_split_lbls["I/O Wait"].setText(f"{s.get('cpu_iowait', 0.0):.1f}%")
        self.cpu_split_lbls["Idle"].setText(f"{s.get('cpu_idle', 0.0):.1f}%")

        if not self.core_bars:
            for i in range(len(s["cores"])):
                lab, bar, val = QLabel(f"Core {i}"), QProgressBar(), QLabel("0%")
                lab.setObjectName("mono_muted")
                bar.setRange(0, 100)
                bar.setTextVisible(False)
                val.setFixedWidth(46)
                val.setObjectName("mono")
                self.cores_l.addWidget(lab, i // 2, (i % 2) * 3)
                self.cores_l.addWidget(bar, i // 2, (i % 2) * 3 + 1)
                self.cores_l.addWidget(val, i // 2, (i % 2) * 3 + 2)
                self.core_bars.append((bar, val))
        for (bar, val), c in zip(self.core_bars, s["cores"]):
            bar.setValue(int(c))
            col = _score_color(c, invert=False)
            bar.setStyleSheet(
                f"QProgressBar {{ background: {DIVIDER}; border-radius: 4px; min-height: 7px; max-height: 7px; }}"
                f"QProgressBar::chunk {{ background: {col}; border-radius: 4px; }}"
            )
            val.setText(f"{c:.0f}%")
        if not s["slow"] or not self.isVisible():
            return
        if time.time() - self._last_hist > 15:
            self._hist_cache = T.query_sensor_stats(24.0)
            self._last_hist = time.time()
        rows, lv = [], []
        for t in s["temps"]:
            cur, crit = t["current"], t["critical"]
            h = self._hist_cache.get(f"{t['chip']}:{t['label']}", {})
            st = "CRITICAL" if (cur >= 92 or (crit and cur >= crit - 3)) else ("WARNING" if cur >= 80 else "GOOD")
            rows.append([
                t["chip"], t["label"], (f"{cur:.1f} °C", cur),
                f"{h.get('min', cur):.1f}°", f"{h.get('avg', cur):.1f}°", f"{h.get('max', cur):.1f}°",
                f"{t['high']:.0f}°" if t["high"] else "-", f"{crit:.0f}°" if crit else "-", st,
            ])
            lv.append(st)
        self.temps.set_rows(rows, lv)
        self.fans.set_rows([[f["chip"], f["label"], (f"{f['rpm']:.0f}", f["rpm"])] for f in s["fans"]])
        self.gpus.set_rows([[
            g["name"], g.get("power_state", "-"),
            f"{g['util']:.0f}%" if g["util"] is not None else "n/a",
            f"{C.fmt_bytes(g['mem_used'])} / {C.fmt_bytes(g['mem_total'])}" if g["mem_total"] else "n/a",
            f"{g['temp']:.0f} °C" if g["temp"] else "n/a",
            f"{g['power']:.1f} W" if g["power"] else "n/a",
            f"{g['clock']:.0f} MHz" if g["clock"] else "n/a",
            g.get("note", ""),
        ] for g in s["gpu"]])


class HistoryPage(Page):
    title, icon, ttl = "History", "📈", 30

    def __init__(self, win):
        super().__init__(win)
        self.win_box = QComboBox()
        for label, hrs in (("Last 1 hour", 1.0), ("Last 6 hours", 6.0), ("Last 24 hours", 24.0), ("Last 7 days", 168.0), ("Last 30 days", 720.0)):
            self.win_box.addItem(label, hrs)
        self.win_box.setCurrentIndex(2)
        self.win_box.currentIndexChanged.connect(lambda *_: self.refresh())
        self.head("Historical Telemetry & Alerts", "SQLite 30-second telemetry history, peak spikes & threshold events",
                  self.win_box, self.button("Refresh", self.refresh))

        row = QHBoxLayout()
        self.c_samples = Card("Recorded Samples")
        self.c_peak = Card("Peak Temperature")
        self.c_throt = Card("Throttle Events")
        self.c_avgcpu = Card("Avg CPU / RAM")
        for c in (self.c_samples, self.c_peak, self.c_throt, self.c_avgcpu):
            row.addWidget(c)
        self.outer.addLayout(row)

        self.chart = TrendChart("CPU %, Memory % & Peak Temp °C")
        self.outer.addWidget(framed(self.chart))

        tabs = QTabWidget()
        self.stat_tbl = Table(["Metric", "Min", "Avg", "Max"], search=False, widths=[200, 140, 140, 0])
        self.alert_tbl = Table(["Timestamp", "Severity", "Category", "Alert", "Detail"], widths=[150, 95, 110, 220, 0])
        tabs.addTab(self.stat_tbl, "Window Summary")
        tabs.addTab(self.alert_tbl, "Recorded Alerts")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        hrs = float(self.win_box.currentData() or 24.0)

        def work():
            return {"win": T.query_telemetry_window(hrs), "alerts": T.query_alerts(100)}

        def apply(r):
            w = r["win"]
            samples = w["samples"]
            st = w["stats"]
            self.c_samples.set(str(len(samples)), f"Window: {hrs:.0f}h")
            mx_t = st.get("max_temp_c", {}).get("max")
            self.c_peak.set(f"{mx_t:.1f} °C" if mx_t is not None else "n/a", "window maximum")
            self.c_throt.set(str(st.get("throttle_events", 0)), "samples with throttling")
            ac = st.get("cpu_pct", {}).get("avg")
            am = st.get("mem_pct", {}).get("avg")
            self.c_avgcpu.set(f"{ac:.1f}% / {am:.1f}%" if ac is not None and am is not None else "n/a", "CPU avg / RAM avg")

            self.chart.set_series([
                ("CPU %", ACCENT, [x["cpu_pct"] or 0 for x in samples]),
                ("RAM %", GREEN, [x["mem_pct"] or 0 for x in samples]),
                ("Max Temp °C", ORANGE, [x["max_temp_c"] for x in samples if x["max_temp_c"] is not None]),
            ])
            srows = []
            for key, label in (("cpu_pct", "CPU Utilization %"), ("mem_pct", "Memory Utilization %"),
                               ("max_temp_c", "Peak Temp °C"), ("fan_rpm", "Fan RPM"),
                               ("net_down_bps", "Network Download B/s"), ("net_up_bps", "Network Upload B/s")):
                m = st.get(key, {})
                srows.append([label, str(m.get("min", "-")), str(m.get("avg", "-")), str(m.get("max", "-"))])
            self.stat_tbl.set_rows(srows)
            self.alert_tbl.set_rows(
                [[time.strftime("%Y-%m-%d %H:%M", time.localtime(a["ts"])), a["severity"], a["category"], a["title"], a["detail"]]
                 for a in r["alerts"]],
                [a["severity"] for a in r["alerts"]],
            )

        self.load(work, apply, done)


class BatteryPage(Page):
    title, icon, ttl = "Battery", "🔋", 60

    def __init__(self, win):
        super().__init__(win)
        self.head("Battery & Wireless Power", "Multi-battery wear/health, voltage/current/power draw & Bluetooth peripheral batteries",
                  self.button("Refresh", self.refresh))
        self.msg = QLabel("")
        self.msg.setObjectName("muted")
        self.outer.addWidget(self.msg)
        row = QHBoxLayout()
        self.r_charge, self.r_health = Ring("Charge"), Ring("Battery health", invert=True)
        row.addWidget(framed(self.r_charge))
        row.addWidget(framed(self.r_health))
        col = QVBoxLayout()
        self.c_cycles, self.c_state = Card("Charge cycles"), Card("State")
        self.c_hist = Card("Charge history", (GREEN,), fixed_max=100, spark_height=74)
        col.addWidget(self.c_cycles)
        col.addWidget(self.c_state)
        row.addLayout(col, 1)
        row.addWidget(self.c_hist, 2)
        self.outer.addLayout(row)

        tabs = QTabWidget()
        self.bats_tbl = Table(
            ["Battery", "Manufacturer", "Model", "Charge", "Health", "Wear", "Cycles", "Voltage", "Current", "Power", "Status"],
            search=False, widths=[85, 110, 120, 75, 80, 75, 70, 80, 80, 80, 0],
        )
        self.kv = KV()
        self.periph_tbl = Table(["Peripheral", "Kind", "Charge", "Status", "Source"],
                                search=False, widths=[220, 140, 100, 120, 0])
        tabs.addTab(self.bats_tbl, "All Internal Batteries")
        tabs.addTab(self.kv, "Primary Battery Specs")
        tabs.addTab(self.periph_tbl, "Wireless && Attached Device Batteries")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {"bats": C.battery(), "periph": C.peripheral_batteries()}

        def apply(r):
            bats = r["bats"]
            per = r["periph"]
            self.periph_tbl.set_rows([
                [p["name"], p["kind"], f"{p['capacity']:.0f}%" if p["capacity"] is not None else "n/a", p["status"], p["source"]]
                for p in per
            ])
            if not bats:
                self.msg.setText("No internal system battery detected (desktop PC or not exposed by kernel).")
                self.bats_tbl.set_rows([])
                self.kv.set({})
                self.r_charge.set_value(None)
                self.r_health.set_value(None)
                return
            self.msg.setText(f"Detected {len(bats)} internal battery unit(s).")
            self.bats_tbl.set_rows([
                [
                    b["name"], b["manufacturer"], b["model"],
                    f"{b['capacity']:.0f}%" if b["capacity"] is not None else "n/a",
                    f"{b['health']:.1f}%" if b["health"] is not None else "n/a",
                    f"{b['wear']:.1f}%" if b["wear"] is not None else "n/a",
                    f"{b['cycles']:.0f}" if b["cycles"] is not None else "n/a",
                    f"{b['voltage']:.2f} V" if b["voltage"] else "n/a",
                    f"{b['current_a']:.2f} A" if b.get("current_a") is not None else "n/a",
                    f"{b['power_w']:.1f} W" if b["power_w"] else "n/a",
                    b["status"],
                ]
                for b in bats
            ])
            b = bats[0]
            self.r_charge.set_value(b["capacity"], b["status"])
            self.r_health.set_value(b["health"], C.battery_verdict(b))
            cy = b["cycles"]
            self.c_cycles.set(f"{cy:.0f}" if cy is not None else "n/a",
                              f"≈ {cy / 8:.0f}% of 800-cycle rating" if cy else "cycle count not reported")
            tl = f" · {b['time_h']:.1f}h {'left' if b['status'] == 'Discharging' else 'to full'}" if b["time_h"] else ""
            self.c_state.set(b["status"], f"AC: {'connected' if b['ac'] else 'unplugged' if b['ac'] is not None else 'unknown'}{tl}")
            u = b["unit"]
            self.kv.set({
                "Battery": b["name"], "Manufacturer": b["manufacturer"], "Model": b["model"],
                "Serial": b.get("serial", "n/a"), "Technology": b["technology"], "Status": b["status"],
                "Charge": f"{b['capacity']:.0f}%" if b["capacity"] is not None else "n/a",
                "Health (full vs design)": f"{b['health']:.1f}% ({C.battery_verdict(b)})" if b["health"] else "n/a",
                "Wear": f"{b['wear']:.1f}%" if b["wear"] is not None else "n/a",
                "Design capacity": f"{b['design']:.2f} {u}" if b["design"] else "n/a",
                "Full capacity now": f"{b['full']:.2f} {u}" if b["full"] else "n/a",
                "Energy now": f"{b['now']:.2f} {u}" if b["now"] is not None else "n/a",
                "Voltage": f"{b['voltage']:.2f} V" if b["voltage"] else "n/a",
                "Current": f"{b['current_a']:.2f} A" if b.get("current_a") is not None else "n/a",
                "Power draw": f"{b['power_w']:.1f} W" if b["power_w"] else "n/a",
                "Temperature": f"{b['temp']:.1f} °C" if b["temp"] is not None else "n/a",
                "Cycle count": f"{b['cycles']:.0f}" if b["cycles"] is not None else "n/a",
            })
        self.load(work, apply, done)

    def on_sample(self, s):
        if s["battery"]:
            b = s["battery"][0]
            if b["capacity"] is not None:
                self.c_hist.set(f"{b['capacity']:.0f}%", b["status"], b["capacity"])


class NetworkPage(Page):
    title, icon, ttl = "Network", "🌐", 5

    def __init__(self, win):
        super().__init__(win)
        self.head("Network & Auto-Scaling Transfer Monitor",
                  "Adaptive bps/Kbps/Mbps/Gbps live throughput, traffic, interfaces, DNS/internet latency & connections",
                  self.button("Refresh", self.refresh))

        # 4-col grid matching TSX NetworkPortsPage (2-col wide live transfer chart + Session Traffic + Errors/Packets)
        row = QGridLayout()
        row.setSpacing(14)

        net_card = QFrame(); net_card.setObjectName("card")
        nl = QVBoxLayout(net_card); nl.setContentsMargins(16, 13, 16, 12); nl.setSpacing(6)
        nh = QHBoxLayout()
        nt = QLabel("Live Transfer Rate (Auto Kbps / Mbps)"); nt.setObjectName("muted")
        self.lbl_scale = QLabel("Scale: bps / bps")
        self.lbl_scale.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 11px; font-weight: 600; color: {BLUE};")
        nh.addWidget(nt); nh.addStretch(1); nh.addWidget(self.lbl_scale)
        nl.addLayout(nh)

        rates = QHBoxLayout(); rates.setSpacing(24)
        dl_box = QHBoxLayout(); dl_box.setSpacing(6)
        dl_tag = QLabel("Download"); dl_tag.setObjectName("muted")
        self.lbl_down = QLabel("--"); self.lbl_down.setObjectName("kpi_md")
        dl_box.addWidget(dl_tag); dl_box.addWidget(self.lbl_down)
        ul_box = QHBoxLayout(); ul_box.setSpacing(6)
        ul_tag = QLabel("Upload"); ul_tag.setObjectName("muted")
        self.lbl_up = QLabel("--")
        self.lbl_up.setStyleSheet(f"font-family: {MONO_FONT}; font-size: 18px; font-weight: 700; color: {GREEN};")
        ul_box.addWidget(ul_tag); ul_box.addWidget(self.lbl_up)
        rates.addLayout(dl_box); rates.addLayout(ul_box); rates.addStretch(1)
        nl.addLayout(rates)

        self.net_spark = Spark((BLUE, GREEN), height=64)
        nl.addWidget(self.net_spark)
        row.addWidget(net_card, 0, 0, 1, 2)

        self.c_rx = Card("Received / Sent")
        self.c_err = Card("Packets & Errors")
        row.addWidget(self.c_rx, 0, 2)
        row.addWidget(self.c_err, 0, 3)
        for c_i in range(4):
            row.setColumnStretch(c_i, 1)
        self.outer.addLayout(row)

        tabs = QTabWidget()
        self.ifs = Table(["Interface", "State", "Speed", "MTU", "IPv4", "IPv6", "MAC", "Received", "Sent"],
                         widths=[110, 70, 90, 60, 130, 200, 135, 95, 0])
        self.conns = Table(["Proto", "Local", "Remote", "External", "PID", "Process"],
                           widths=[70, 200, 220, 85, 70, 0])
        self.extra = KV()
        tabs.addTab(self.ifs, "Interfaces")
        tabs.addTab(self.conns, "Active connections")
        tabs.addTab(self.extra, "Gateway / DNS / Wi-Fi / Latency")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {"ifs": C.net_interfaces(), "conns": C.connections(), "extra": C.net_extra()}

        def apply(r):
            self.ifs.set_rows(r["ifs"], ["ok" if row[1] == "UP" else None for row in r["ifs"]])
            self.conns.set_rows([[c["proto"], c["local"], c["remote"], c["external"], c["pid"] or 0, c["process"]] for c in r["conns"]])
            self.extra.set(r["extra"])
        self.load(work, apply, done)

    def on_sample(self, s):
        t = s["net_tot"]
        du, uu = _bitrate_unit(s["down"]), _bitrate_unit(s["up"])
        self.lbl_scale.setText(f"Scale: {du} / {uu}")
        self.lbl_down.setText(C.fmt_bitrate(s["down"]))
        self.lbl_up.setText(C.fmt_bitrate(s["up"]))
        self.net_spark.push(s["down"], s["up"])
        self.c_rx.set(f"↓ {C.fmt_bytes(t['bytes_recv'])}", f"↑ Sent {C.fmt_bytes(t['bytes_sent'])}")
        self.c_err.set(f"{t['packets_recv'] + t['packets_sent']:,}",
                       f"Err {t['errin'] + t['errout']} · Drop {t['dropin'] + t['dropout']}")


class DevicesPage(Page):
    title, icon, ttl = "Devices", "📡", 300

    def __init__(self, win):
        super().__init__(win)
        self.deep = QCheckBox("Probe common open ports on LAN devices")
        self.deep.setChecked(True)
        self.btn = self.button("Scan Authorized LAN", self.refresh, primary=True)
        self.head("Connected & Past Devices", "Active LAN discovery + persistent USB/LAN first-seen & last-seen history", self.deep, self.btn)
        self.status = QLabel("Only scan networks you own or are authorized to administer.")
        self.status.setObjectName("muted")
        self.outer.addWidget(self.status)
        tabs = QTabWidget()
        self.table = Table(["IP address", "MAC", "Vendor", "Hostname", "Open ports", "Notes"],
                           widths=[130, 145, 200, 180, 150, 0])
        self.hist = Table(["Kind", "Device / Host", "Vendor", "Identifier", "First Seen", "Last Seen", "Seen Count"],
                          widths=[70, 220, 150, 160, 145, 145, 0])
        tabs.addTab(self.table, "Active LAN Devices")
        tabs.addTab(self.hist, "Past && Persistent Device History")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        self.btn.setEnabled(False)
        self.status.setText("Scanning active subnet…")
        deep = self.deep.isChecked()

        def work():
            return {"lan": C.lan_scan(deep), "hist": T.get_device_history(limit=150)}

        def apply(res):
            self.btn.setEnabled(True)
            r = res["lan"]
            if r.get("error"):
                self.status.setText(r["error"])
            else:
                self.status.setText(f"{len(r['devices'])} device(s) on {r['network']} · gateway {r['gateway']} via {r['iface']}")
                self.table.set_rows([[d["ip"], d["mac"], d["vendor"], d["host"], d["ports"], d["flags"]] for d in r["devices"]],
                                    [d["level"] for d in r["devices"]])
            self.hist.set_rows([[
                h["kind"].upper(), h["name"], h["vendor"], h["identifier"],
                time.strftime("%Y-%m-%d %H:%M", time.localtime(h["first_seen"])),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(h["last_seen"])),
                h["seen_count"],
            ] for h in res["hist"]])

        def finish():
            self.btn.setEnabled(True)
            if done:
                done()

        self.load(work, apply, finish)


class PortsPage(Page):
    title, icon, ttl = "Open ports", "🔌", 10

    def __init__(self, win):
        super().__init__(win)
        self.head("Open Ports & Socket Exposure", "Distinguishes localhost-only bindings from network-reachable services",
                  self.button("Refresh", self.refresh))
        row = QHBoxLayout()
        self.c_all, self.c_exp, self.c_loc = Card("Listening sockets"), Card("Network reachable"), Card("Localhost only")
        for c in (self.c_all, self.c_exp, self.c_loc):
            row.addWidget(c)
        self.outer.addLayout(row)
        self.table = Table(["Proto", "Port", "Service", "Address", "Exposure", "PID", "Process"],
                           widths=[70, 80, 140, 155, 185, 70, 0])
        self.outer.addWidget(self.table, 1)

    def refresh(self, done=None):
        def apply(rows):
            exp = sum(1 for r in rows if r["exposed"])
            self.c_all.set(str(len(rows)))
            self.c_exp.set(str(exp), "bound to 0.0.0.0 / :: / LAN IP")
            self.c_loc.set(str(len(rows) - exp), "bound to 127.0.0.1 / ::1")
            self.table.set_rows([[r["proto"], r["port"], r["service"], r["address"], r["scope"], r["pid"] or 0, r["process"]] for r in rows],
                                [r["level"] for r in rows])
            self.table.sort(1, desc=False)
        self.load(C.listening, apply, done)


class ProcessesPage(Page):
    title, icon, ttl = "Processes", "⚙", 3

    def __init__(self, win):
        super().__init__(win)
        self.only_sus = QCheckBox("Show investigation signals only")
        self.only_sus.stateChanged.connect(lambda *_: self.refresh())
        kill = self.button("Terminate selected", self.kill)
        kill.setObjectName("danger")
        self.head("Processes", "Live running processes, I/O totals, runtime & investigation signals (never proof of malware)",
                  self.only_sus, kill)
        row = QHBoxLayout()
        self.c_tot, self.c_sus = Card("Running processes"), Card("Investigation signals")
        row.addWidget(self.c_tot)
        row.addWidget(self.c_sus)
        self.outer.addLayout(row)
        self.table = Table(["PID", "PPID", "Name", "User", "CPU %", "Memory", "Disk I/O", "State", "Duration", "Signal", "Why flagged", "Command"],
                           widths=[65, 65, 145, 95, 65, 85, 85, 75, 85, 65, 230, 0])
        self.outer.addWidget(self.table, 1)
        self.busy = False
        self._prompting = False
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(3500)
        self.first = True

    def _tick(self):
        if self.isVisible() and not self._prompting:
            self.refresh()

    def refresh(self, done=None):
        if self.busy:
            if done:
                done()
            return
        self.busy = True

        def apply(procs):
            sus = [p for p in procs if p["level"] in ("high", "med")]
            self.c_tot.set(str(len(procs)))
            self.c_sus.set(str(len(sus)), "none flagged" if not sus else "inspect manually (signal only)")
            shown = [p for p in procs if p["level"]] if self.only_sus.isChecked() else procs
            self.table.set_rows([[
                p["pid"], p["ppid"], p["name"], p["user"], p["cpu"],
                (C.fmt_bytes(p["rss"]), p["rss"]),
                (C.fmt_bytes(p["io_bytes"]), p["io_bytes"]),
                p["state"], (C.fmt_duration(p["uptime_sec"]), p["uptime_sec"]),
                (p["level"] or "").upper(), p["why"], p["cmd"],
            ] for p in shown], [p["level"] for p in shown], preserve_col=0)
            if self.first:
                self.table.sort(4, desc=True)
                self.first = False

        def fin():
            self.busy = False
            if done:
                done()

        self.load(C.processes, apply, fin)

    def kill(self):
        row = self.table.selected_row()
        if not row:
            QMessageBox.information(self, "No Process Selected", "Select a process row in the table first, then click Terminate.")
            return
        try:
            pid = int(row[0])
        except ValueError:
            return
        name = row[2]
        if pid == os.getpid():
            QMessageBox.warning(self, "Cannot Terminate Self", "Close the SysInsight window instead of terminating its own process.")
            return
        self._prompting = True
        try:
            if QMessageBox.question(
                self, "Terminate Process", f"Send SIGTERM to '{name}' (PID {pid})?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                return
            ok, msg = _terminate_pid(pid, sig_kill=False)
            if not ok:
                QMessageBox.warning(self, "Could not terminate process", msg)
                return
            time.sleep(0.35)
            still_alive = False
            try:
                proc = psutil.Process(pid)
                still_alive = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
            except psutil.NoSuchProcess:
                still_alive = False
            except Exception:
                still_alive = False
            if still_alive:
                if QMessageBox.warning(
                    self, "Process Still Running",
                    f"'{name}' (PID {pid}) ignored SIGTERM.\nForce terminate immediately with SIGKILL (kill -9)?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                ) == QMessageBox.StandardButton.Yes:
                    ok2, msg2 = _terminate_pid(pid, sig_kill=True)
                    if not ok2:
                        QMessageBox.warning(self, "Force kill failed", msg2)
        finally:
            self._prompting = False
        self.refresh()


class StartupPage(Page):
    title, icon, ttl = "Startup & Boot", "🚀", 300

    def __init__(self, win):
        super().__init__(win)
        self.head("Startup Items & Boot Time", "Autostart desktop apps, systemd units, timers, cron & boot bottlenecks",
                  self.button("Rescan", self.refresh))
        row = QHBoxLayout()
        self.c_total = Card("Total boot time")
        self.c_fw, self.c_kern, self.c_user = Card("Firmware + loader"), Card("Kernel + initrd"), Card("Userspace")
        for c in (self.c_total, self.c_fw, self.c_kern, self.c_user):
            row.addWidget(c)
        self.outer.addLayout(row)
        tabs = QTabWidget()
        self.auto = Table(["Name", "Enabled", "Scope", "Command", "File"], widths=[210, 75, 75, 360, 0])
        self.svc = Table(["Service", "State", "Sub-state", "Description"], widths=[290, 85, 85, 0])
        self.usvc = Table(["Service", "State", "Sub-state", "Description"], widths=[290, 85, 85, 0])
        self.tim = Table(["Timer", "State", "Sub-state", "Description"], widths=[290, 85, 85, 0])
        self.cron = Table(["Source", "Entry"], widths=[210, 0])
        self.blame = Table(["Time", "Unit"], search=False, widths=[110, 0])
        for w, n in ((self.auto, "Autostart"), (self.svc, "System services"), (self.usvc, "User services"),
                     (self.tim, "Timers"), (self.cron, "Cron jobs"), (self.blame, "Boot blame")):
            tabs.addTab(w, n)
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {"auto": C.autostart_items(), "svc": C.systemd_units("service"),
                    "usvc": C.systemd_units("service", user=True), "tim": C.systemd_units("timer"),
                    "cron": C.cron_jobs(), "boot": C.boot_info()}

        def apply(r):
            self.auto.set_rows([[a["name"], a["enabled"], a["scope"], a["command"], a["file"]] for a in r["auto"]],
                               ["high" if a["risky"] else None for a in r["auto"]])
            for tbl, key in ((self.svc, "svc"), (self.usvc, "usvc"), (self.tim, "tim")):
                tbl.set_rows([[u["unit"], u["active"], u["sub"], u["desc"]] for u in r[key]], [u["level"] for u in r[key]])
            self.cron.set_rows([[a, b] for a, b, _ in r["cron"]], ["high" if x[2] else None for x in r["cron"]])
            b = r["boot"]
            seg = dict(b["segments"])
            self.c_total.set(f"{b['total']:.1f} s" if b["total"] else "n/a", "" if b["total"] else "systemd-analyze unavailable")
            self.c_fw.set(f"{seg.get('firmware', 0) + seg.get('loader', 0):.1f} s", "BIOS/UEFI + bootloader")
            self.c_kern.set(f"{seg.get('kernel', 0) + seg.get('initrd', 0):.1f} s", "kernel + initrd")
            self.c_user.set(f"{seg.get('userspace', 0):.1f} s", "userspace init")
            self.blame.set_rows([[(f"{s:.2f} s", s), u] for s, u in b["blame"]])
            self.blame.sort(0, desc=True)
        self.load(work, apply, done)


class StoragePage(Page):
    title, icon, ttl = "Storage", "💾", 120

    def __init__(self, win):
        super().__init__(win)
        self.head("Storage, RAID/LVM & SMART Health", "Filesystems, inodes, NVMe/SATA SMART integrity & disk space",
                  self.button("Unlock SMART", win.unlock_root), self.button("Refresh", self.refresh))
        row = QHBoxLayout()
        self.c_io = Card("Disk throughput", (PURPLE, ACCENT), spark_height=52)
        self.c_used = Card("Total used")
        row.addWidget(self.c_io, 2)
        row.addWidget(self.c_used, 1)
        self.outer.addLayout(row)
        tabs = QTabWidget()
        self.parts = Table(["Mount", "Device", "Type", "Total", "Used", "Free", "Use %", "Inodes %"],
                           widths=[170, 155, 70, 90, 90, 90, 75, 0])
        self.smart = Table(
            ["Disk", "Model", "Size", "Type", "SMART", "Temp", "Power-On Hrs", "Wear", "Reallocated", "Spare %", "Media Err", "Unsafe Shut", "Note"],
            search=False, widths=[65, 165, 70, 80, 75, 60, 90, 60, 80, 70, 75, 85, 0],
        )
        self.raid_kv = KV()
        self.home = Table(["Folder in home", "Size"], search=False, widths=[500, 0])
        scan = self.button("Scan home folders", self.scan_home)
        hw = QWidget()
        hl = QVBoxLayout(hw)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.addWidget(scan, 0, Qt.AlignmentFlag.AlignLeft)
        hl.addWidget(self.home, 1)
        tabs.addTab(self.parts, "Partitions")
        tabs.addTab(self.smart, "Physical Drives && SMART")
        tabs.addTab(self.raid_kv, "RAID && LVM")
        tabs.addTab(hw, "Biggest folders")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {"parts": C.disks(), "smart": C.smart_details(allow_prompt=False), "rl": C.storage_raid_lvm()}

        def apply(r):
            rows, lv = [], []
            for d in r["parts"]:
                rows.append([
                    d["mount"], d["device"], d["fstype"],
                    (C.fmt_bytes(d["total"]), d["total"]),
                    (C.fmt_bytes(d["used"]), d["used"]),
                    (C.fmt_bytes(d["free"]), d["free"]),
                    (f"{d['percent']:.0f}%", d["percent"]),
                    f"{d.get('inode_pct', 0):.1f}%",
                ])
                lv.append("high" if d["percent"] > 90 else "med" if d["percent"] > 75 else None)
            self.parts.set_rows(rows, lv)
            srows, slv = [], []
            for s in r["smart"]:
                sp = "PASSED" if s["smart_passed"] is True else ("FAILED" if s["smart_passed"] is False else "Unknown")
                srows.append([
                    s["disk"], s["model"], s["size"], s["kind"], sp,
                    f"{s['temp_c']}°C" if s["temp_c"] is not None else "-",
                    s["power_on_hours"] if s["power_on_hours"] is not None else "-",
                    f"{s['wear_pct']}%" if s["wear_pct"] is not None else "-",
                    s["reallocated"] if s["reallocated"] is not None else "-",
                    f"{s['available_spare']}%" if s.get("available_spare") is not None else "-",
                    s["media_errors"] if s.get("media_errors") is not None else "-",
                    s["unsafe_shutdowns"] if s.get("unsafe_shutdowns") is not None else "-",
                    s["note"],
                ])
                slv.append("CRITICAL" if s["smart_passed"] is False else None)
            self.smart.set_rows(srows, slv)
            rl = r["rl"]
            self.raid_kv.set({
                "MD RAID Arrays (/proc/mdstat)": " | ".join(rl.get("raid", [])) or "None configured",
                "LVM Logical Volumes": " | ".join(rl.get("lvm", [])) or "None detected",
            })
            tot = sum(d["total"] for d in r["parts"])
            used = sum(d["used"] for d in r["parts"])
            self.c_used.set(C.fmt_bytes(used), f"of {C.fmt_bytes(tot)} across {len(r['parts'])} mount(s)")
        self.load(work, apply, done)

    def scan_home(self):
        self.home.set_rows([["Scanning… please wait", ""]])
        self.load(C.big_dirs, lambda rows: (self.home.set_rows(rows), self.home.sort(1, desc=True)))

    def on_sample(self, s):
        self.c_io.set(f"R {C.fmt_rate(s['disk_r'])}   W {C.fmt_rate(s['disk_w'])}", "", s["disk_r"], s["disk_w"])


class SoftwarePage(Page):
    title, icon, ttl = "Software", "📦", 600

    def __init__(self, win):
        super().__init__(win)
        self.head("Software & Kernel Environment", "APT packages, updates, repositories, Snap/Flatpak, kernel modules & crash dumps",
                  self.button("Rescan", self.refresh))
        row = QHBoxLayout()
        self.c_apt, self.c_up, self.c_snap, self.c_flat = Card("APT packages"), Card("Updates available"), Card("Snaps"), Card("Flatpaks")
        for c in (self.c_apt, self.c_up, self.c_snap, self.c_flat):
            row.addWidget(c)
        self.outer.addLayout(row)
        tabs = QTabWidget()
        self.big = Table(["Package", "Version", "Size"], widths=[280, 240, 0])
        self.rec = Table(["Installed on", "Package", "Version"], widths=[190, 280, 0])
        self.upg = Table(["Package", "Current", "New"], widths=[280, 240, 0])
        self.sf = Table(["Name", "Version", "Type"], widths=[280, 240, 0])
        self.repos = Table(["Configured APT Source"], widths=[0])
        self.kmods = Table(["Module", "Size", "Ref Count", "State"], widths=[220, 110, 95, 0])
        self.crashes = Table(["Crash Report (/var/crash)", "Timestamp", "Size"], search=False, widths=[320, 170, 0])
        for w, n in (
            (self.big, "Largest"), (self.rec, "Recently installed"), (self.upg, "Updates"),
            (self.sf, "Snap & Flatpak"), (self.repos, "APT Repositories"),
            (self.kmods, "Kernel Modules"), (self.crashes, "Crash Reports"),
        ):
            tabs.addTab(w, n)
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {"pkg": C.packages(), "mods": C.kernel_modules()}

        def apply(res):
            r = res["pkg"]
            self.c_apt.set(str(r["count"]))
            self.c_up.set(str(len(r["upgradable"])), "sudo apt upgrade" if r["upgradable"] else "up to date")
            self.c_snap.set(str(len(r["snaps"])))
            self.c_flat.set(str(len(r["flatpaks"])))
            self.big.set_rows(r["largest"])
            self.big.sort(2, desc=True)
            self.rec.set_rows(r["recent"])
            self.upg.set_rows(r["upgradable"])
            self.sf.set_rows(r["snaps"] + r["flatpaks"])
            self.repos.set_rows([[line] for line in r.get("repos", [])])
            self.kmods.set_rows([[m["module"], (C.fmt_bytes(m["size_bytes"]), m["size_bytes"]), m["instances"], m["state"]] for m in res["mods"]])
            self.crashes.set_rows([[c["file"], c["time"], c["size"]] for c in r.get("crashes", [])])
        self.load(work, apply, done)


class UsagePage(Page):
    title, icon, ttl = "App usage", "⏱", 15

    def __init__(self, win):
        super().__init__(win)
        self.head("App Usage, Screen Time & Idle Analytics", "Collected by background tracker daemon (Day / Week / Month)",
                  self.button("Refresh", self.refresh))
        row = QHBoxLayout()
        self.c_today, self.c_avg, self.c_top, self.c_idle = (
            Card("Screen time today"), Card("Daily average (7d)"), Card("Most used today"), Card("Idle time today")
        )
        for c in (self.c_today, self.c_avg, self.c_top, self.c_idle):
            row.addWidget(c)
        self.outer.addLayout(row)
        self.chart = BarChart()
        self.outer.addWidget(framed(self.chart))
        self.note = QLabel("")
        self.note.setObjectName("muted")
        self.note.setWordWrap(True)
        self.outer.addWidget(self.note)
        tabs = QTabWidget()
        self.f_today = Table(["App", "Focused time"], search=False, widths=[380, 0])
        self.f_week = Table(["App", "Focused time (7d)"], search=False, widths=[380, 0])
        self.f_month = Table(["App", "Focused time (30d)"], search=False, widths=[380, 0])
        self.r_week = Table(["App", "Open time (7d)"], search=False, widths=[380, 0])
        self.r_month = Table(["App", "Open time (30d)"], search=False, widths=[380, 0])
        for w, n in (
            (self.f_today, "Focused today"), (self.f_week, "Focused 7d"), (self.f_month, "Focused 30d"),
            (self.r_week, "Open time 7d"), (self.r_month, "Open time 30d"),
        ):
            tabs.addTab(w, n)
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def apply(r):
            days = r["days"]
            vals = [r["screen"][d] for d in days]
            idle_vals = [r.get("idle", {}).get(d, 0.0) for d in days]
            labs = [time.strftime("%a", time.strptime(d, "%Y-%m-%d")) for d in days]
            self.chart.set(labs, vals)
            self.c_today.set(C.fmt_duration(vals[-1]), "active session time")
            self.c_avg.set(C.fmt_duration(sum(vals) / 7), "")
            self.c_idle.set(C.fmt_duration(idle_vals[-1]), "idle duration today")
            top = r["focus_today"] or r["run_today"]
            self.c_top.set(top[0][0] if top else "collecting…", C.fmt_duration(top[0][1]) if top else "")

            def rows(lst):
                return [[n, (C.fmt_duration(s), s)] for n, s in lst]
            self.f_today.set_rows(rows(r["focus_today"]))
            self.f_week.set_rows(rows(r["focus_week"]))
            self.f_month.set_rows(rows(r.get("focus_month", [])))
            self.r_week.set_rows(rows(r["run_week"]))
            self.r_month.set_rows(rows(r.get("run_month", [])))
            for t in (self.f_today, self.f_week, self.f_month, self.r_week, self.r_month):
                t.sort(1, desc=True)
            notes = []
            if not shutil.which("xdotool"):
                notes.append("Install 'xdotool' for focused-window tracking on X11.")
            if os.environ.get("XDG_SESSION_TYPE") == "wayland":
                notes.append("Wayland session detected: GNOME Shell / Open Time fallback used when active.")
            notes.append("Background tracker is " + ("RUNNING." if T.is_running_elsewhere() else "embedded in this session."))
            self.note.setText("  ".join(notes))
        self.load(T.summary, apply, done)


class DeepInfoPage(Page):
    title, icon, ttl = "Deep Information", "🔬", 180

    def __init__(self, win):
        super().__init__(win)
        self.head("Deep Hardware & Firmware Inspection",
                  "SMBIOS/DMI tables, physical DIMMs, full SMART/NVMe attributes & platform sensors",
                  self.button("Unlock Privileged Diagnostics", win.unlock_root, primary=True),
                  self.button("Refresh", self.refresh))
        tabs = QTabWidget()
        self.dmi_txt = QPlainTextEdit()
        self.dmi_txt.setReadOnly(True)
        self.dimm_tbl = Table(["Locator", "Bank", "Size", "Type", "Rated", "Configured", "Manufacturer", "Part", "Serial"],
                              search=False, widths=[95, 95, 85, 75, 90, 90, 120, 140, 0])
        self.smart_attrs = Table(["Disk", "ID", "Attribute", "Value", "Worst", "Thresh", "Raw"],
                                 widths=[70, 50, 220, 70, 70, 70, 0])
        self.raw_sensors = Table(["Chip", "Sensor", "Current", "High", "Crit", "Source"],
                                 widths=[150, 180, 95, 85, 85, 0])
        tabs.addTab(self.dmi_txt, "SMBIOS / DMI System")
        tabs.addTab(self.dimm_tbl, "Physical RAM DIMMs")
        tabs.addTab(self.smart_attrs, "SMART Attribute Tables")
        tabs.addTab(self.raw_sensors, "All Platform Sensors")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {
                "sys": C.system_info(allow_prompt=False),
                "dmi": PH.run_privileged("dmidecode_system", ttl=600.0, allow_prompt=False),
                "ram": C.ram_modules(allow_prompt=False),
                "smart": C.smart_details(allow_prompt=False),
                "sensors": C.sensors(),
            }

        def apply(r):
            dmi = r["dmi"]
            if dmi.get("ok") and dmi.get("stdout"):
                self.dmi_txt.setPlainText(dmi["stdout"])
            else:
                lines = [f"{k}: {v}" for k, v in r["sys"].items()]
                lines.append("\n[Tip] Click 'Unlock Privileged Diagnostics' above to inspect full SMBIOS tables via pkexec.")
                self.dmi_txt.setPlainText("\n".join(lines))

            self.dimm_tbl.set_rows([[
                s["locator"], s["bank"], s["size"], s["type"],
                s.get("rated_speed", s["speed"]), s["speed"],
                s["manufacturer"], s["part_number"], s["serial"],
            ] for s in r["ram"]["slots"]])
            srows = []
            for d in r["smart"]:
                for a in d.get("attributes", []):
                    srows.append([d["disk"], a["id"], a["name"], a["value"], a["worst"], a["thresh"], a["raw"]])
            self.smart_attrs.set_rows(srows)
            temps, fans = r["sensors"]
            self.raw_sensors.set_rows(
                [[t["chip"], t["label"], f"{t['current']} °C", t["high"] or "-", t["critical"] or "-", t["source"]] for t in temps]
                + [[f["chip"], f["label"], f"{f['rpm']:.0f} RPM", "-", "-", f["source"]] for f in fans]
            )
        self.load(work, apply, done)


class SecurityPage(Page):
    title, icon, ttl = "Security", "🛡", 300

    def __init__(self, win):
        super().__init__(win)
        self.head(
            "Security Center & Multi-Firewall Audit",
            "Inspects UFW, firewalld, nftables, iptables, accounts, SSH, Secure Boot, TPM, LUKS & CPU mitigations",
            self.button("Unlock Root Rules", win.unlock_root),
            self.button("Export HTML Report", lambda: win.export_report(mode="technical")),
            self.button("Rescan", self.refresh, primary=True),
        )
        row = QHBoxLayout()
        self.c_crit = Card("Critical / High")
        self.c_med = Card("Medium")
        self.c_fw = Card("Firewall Posture")
        self.c_unk = Card("Unknown / Unaudited")
        for c in (self.c_crit, self.c_med, self.c_fw, self.c_unk):
            row.addWidget(c)
        self.outer.addLayout(row)

        tabs = QTabWidget()
        self.table = Table(
            ["Severity", "Status", "Category", "Finding", "Method", "Evidence", "Impact & Action"],
            widths=[95, 100, 120, 220, 150, 190, 0],
        )
        self.fw_tbl = Table(["Stack", "Installed", "State", "Policy / Ruleset", "Evidence"],
                            search=False, widths=[110, 90, 150, 280, 0])
        self.acct_kv = KV()
        self.vuln_tbl = Table(["CPU Vulnerability", "Mitigation Status", "Exposed?"],
                              search=False, widths=[200, 420, 0])
        self.logins = QPlainTextEdit()
        self.logins.setReadOnly(True)
        self.kerr = QPlainTextEdit()
        self.kerr.setReadOnly(True)
        tabs.addTab(self.table, "Audit Findings")
        tabs.addTab(self.fw_tbl, "Firewall Stacks (UFW/nft/iptables)")
        tabs.addTab(self.acct_kv, "Accounts && SSH")
        tabs.addTab(self.vuln_tbl, "CPU Mitigations")
        tabs.addTab(self.logins, "Recent Logins")
        tabs.addTab(self.kerr, "Kernel Errors")
        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {
                "audit": SA.run_security_audit(allow_prompt=False),
                "vulns": C.cpu_vulnerabilities(),
                "logins": C.recent_logins(),
                "kerr": C.kernel_errors(),
            }

        def apply(r):
            aud = r["audit"]
            f = aud["findings"]
            cnt = collections.Counter(x["severity"] for x in f)
            self.c_crit.set(str(cnt["CRITICAL"] + cnt["HIGH"]), f"{cnt['CRITICAL']} critical · {cnt['HIGH']} high")
            self.c_med.set(str(cnt["MEDIUM"]))
            fw = aud["firewall"]
            self.c_fw.set("Active" if fw["any_active"] else "Unconfirmed/Off", fw["summary"])
            self.c_unk.set(str(cnt["UNKNOWN"]))
            order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4, "UNKNOWN": 5}
            self.table.set_rows(
                [[
                    (x["severity"], order.get(x["severity"], 9)),
                    x.get("confirmed_status", "Confirmed"),
                    x.get("category", "System"),
                    x["title"],
                    x.get("detection_method", ""),
                    x.get("evidence", ""),
                    f"{x.get('impact', '')} -> {x.get('action', '')}",
                ] for x in f],
                [x["severity"] for x in f],
            )
            self.table.sort(0, desc=False)

            self.fw_tbl.set_rows(
                [[s["stack"], s["installed"], s["state"], s["policy"], s["evidence"]] for s in fw.get("stacks", [])],
                ["GOOD" if s["state"] == "Active" else ("UNKNOWN" if "Unknown" in s["state"] else "WARNING") for s in fw.get("stacks", [])],
            )

            ac = aud.get("accounts", {})
            self.acct_kv.set({
                "UID 0 Accounts": ", ".join(ac.get("uid0_accounts", [])) or "root",
                "Sudo / Admin Members": ", ".join(ac.get("sudo_members", [])) or "None listed",
                "Login-Capable Users": ", ".join(f"{u['user']} ({u['shell']})" for u in ac.get("login_users", [])[:12]),
                "SSH Config": str(ac.get("ssh_config", {})),
                "Recent Auth Failures": f"{len(ac.get('auth_failures', []))} logged" if ac.get("auth_failures") else "None / Root needed for journal",
                "Audit Scope Disclaimer": aud.get("disclaimer", ""),
            })

            vs = r["vulns"]
            self.vuln_tbl.set_rows(
                [[v["name"], v["status"], "Yes" if v["vulnerable"] else "Mitigated / Unaffected"] for v in vs],
                ["WARNING" if v["vulnerable"] else "GOOD" for v in vs],
            )
            self.logins.setPlainText("\n".join(r["logins"]) or "No login history available.")
            self.kerr.setPlainText("\n".join(r["kerr"]) or "No kernel errors logged (or root journal required).")
        self.load(work, apply, done)


class SmartNotifyPage(Page):
    title, icon, ttl = "Smart Notify", "🔔", 20

    def __init__(self, win):
        super().__init__(win)
        self.head(
            "Smart Notify Engine & Alert Center",
            "Deduplicated, hysteresis-aware alerts across Hardware, Software, Security, System & Screen-Time limits",
            self.button("Acknowledge Selected", self.ack_selected),
            self.button("Acknowledge All", self.ack_all),
            self.button("Send Test Alert", self.send_test),
            self.button("Refresh", self.refresh, primary=True),
        )
        tabs = QTabWidget()

        w1 = QWidget()
        l1 = QVBoxLayout(w1)
        l1.setContentsMargins(0, 0, 0, 0)
        self.alert_tbl = Table(
            ["ID", "Timestamp", "Severity", "Category", "Rule", "State", "Acked", "Title", "Detail"],
            widths=[55, 145, 95, 100, 125, 90, 65, 210, 0],
        )
        l1.addWidget(self.alert_tbl, 1)
        tabs.addTab(w1, "Alert History && Acknowledgment")

        cfg_w = QWidget()
        g = QGridLayout(cfg_w)
        g.setContentsMargins(16, 16, 16, 16)
        g.setSpacing(10)

        self.sp_tw = QSpinBox(); self.sp_tw.setRange(50, 105); self.sp_tw.setSuffix(" °C")
        self.sp_tc = QSpinBox(); self.sp_tc.setRange(60, 115); self.sp_tc.setSuffix(" °C")
        self.sp_th = QSpinBox(); self.sp_th.setRange(1, 15); self.sp_th.setSuffix(" °C")
        self.sp_rw = QSpinBox(); self.sp_rw.setRange(50, 98); self.sp_rw.setSuffix(" %")
        self.sp_rc = QSpinBox(); self.sp_rc.setRange(60, 99); self.sp_rc.setSuffix(" %")
        self.sp_dw = QSpinBox(); self.sp_dw.setRange(50, 98); self.sp_dw.setSuffix(" %")
        self.sp_dc = QSpinBox(); self.sp_dc.setRange(60, 99); self.sp_dc.setSuffix(" %")
        self.sp_bl = QSpinBox(); self.sp_bl.setRange(5, 50); self.sp_bl.setSuffix(" %")
        self.sp_bw = QSpinBox(); self.sp_bw.setRange(10, 60); self.sp_bw.setSuffix(" %")
        self.sp_cd = QSpinBox(); self.sp_cd.setRange(30, 3600); self.sp_cd.setSuffix(" s")

        self.chk_quiet = QCheckBox("Enable Quiet Hours (suppress non-critical popups)")
        self.ed_qs = QLineEdit("22:00")
        self.ed_qe = QLineEdit("07:00")
        self.chk_sound = QCheckBox("Play desktop alert sound when notify-send fires")

        self.chk_hw = QCheckBox("Hardware Alerts (Thermal, Fan, Battery, SMART)")
        self.chk_sw = QCheckBox("Software Alerts (Systemd failures, Updates)")
        self.chk_sec = QCheckBox("Security Alerts (Firewall changes, New exposed ports)")
        self.chk_sys = QCheckBox("System Alerts (Disk space, Kernel events)")
        self.chk_scr = QCheckBox("Screen-Time & Break Reminders")

        self.sp_daily_scr = QSpinBox(); self.sp_daily_scr.setRange(0, 1440); self.sp_daily_scr.setSuffix(" min/day (0=off)")
        self.sp_cont_scr = QSpinBox(); self.sp_cont_scr.setRange(0, 480); self.sp_cont_scr.setSuffix(" min streak (0=off)")
        self.ed_app_lim = QLineEdit("{}")
        self.ed_app_lim.setPlaceholderText('e.g. {"firefox": 120, "steam": 60}')

        pairs = [
            ("Temp warning / critical / hysteresis:", self.sp_tw, self.sp_tc, self.sp_th),
            ("RAM warning / critical %:", self.sp_rw, self.sp_rc, None),
            ("Disk warning / critical %:", self.sp_dw, self.sp_dc, None),
            ("Battery low % / wear warn %:", self.sp_bl, self.sp_bw, None),
            ("Alert cooldown (deduplication):", self.sp_cd, None, None),
        ]
        for r, (lbl, w_a, w_b, w_c) in enumerate(pairs):
            g.addWidget(QLabel(lbl), r, 0)
            row_w = QHBoxLayout()
            row_w.addWidget(w_a)
            if w_b:
                row_w.addWidget(w_b)
            if w_c:
                row_w.addWidget(w_c)
            row_w.addStretch(1)
            g.addLayout(row_w, r, 1)

        g.addWidget(self.chk_quiet, 5, 0)
        qh = QHBoxLayout()
        qh.addWidget(QLabel("Start:")); qh.addWidget(self.ed_qs)
        qh.addWidget(QLabel("End:")); qh.addWidget(self.ed_qe)
        g.addLayout(qh, 5, 1)

        g.addWidget(self.chk_sound, 6, 0, 1, 2)
        g.addWidget(self.chk_hw, 7, 0)
        g.addWidget(self.chk_sw, 7, 1)
        g.addWidget(self.chk_sec, 8, 0)
        g.addWidget(self.chk_sys, 8, 1)
        g.addWidget(self.chk_scr, 9, 0, 1, 2)
        g.addWidget(QLabel("Daily Screen-Time Limit:"), 10, 0)
        g.addWidget(self.sp_daily_scr, 10, 1)
        g.addWidget(QLabel("Continuous Active Session Break Reminder:"), 11, 0)
        g.addWidget(self.sp_cont_scr, 11, 1)
        g.addWidget(QLabel("Per-App Daily Limits (JSON minutes):"), 12, 0)
        g.addWidget(self.ed_app_lim, 12, 1)

        save_btn = self.button("Save Smart Notify Rules", self.save_rules, primary=True)
        self.cfg_msg = QLabel("")
        self.cfg_msg.setObjectName("muted")
        g.addWidget(save_btn, 13, 0)
        g.addWidget(self.cfg_msg, 13, 1)
        g.setRowStretch(14, 1)
        tabs.addTab(scroll_wrap(cfg_w), "Alert Rules, Quiet Hours && Screen-Time Limits")

        self.outer.addWidget(tabs, 1)

    def refresh(self, done=None):
        def work():
            return {"alerts": T.query_alerts(150), "settings": T.get_settings()}

        def apply(r):
            self.alert_tbl.set_rows(
                [[
                    a["id"],
                    time.strftime("%Y-%m-%d %H:%M", time.localtime(a["ts"])),
                    a["severity"],
                    a["category"],
                    a.get("rule_key") or "-",
                    "Recovered" if a.get("resolved") else "Active",
                    "Yes" if a.get("acknowledged") else "No",
                    a["title"],
                    a["detail"],
                ] for a in r["alerts"]],
                [("GOOD" if a.get("resolved") else a["severity"]) for a in r["alerts"]],
            )
            s = r["settings"]
            self.sp_tw.setValue(int(s.get("temp_warn_c", 80)))
            self.sp_tc.setValue(int(s.get("temp_crit_c", 92)))
            self.sp_th.setValue(int(s.get("temp_hysteresis_c", 4)))
            self.sp_rw.setValue(int(s.get("ram_warn_pct", 85)))
            self.sp_rc.setValue(int(s.get("ram_crit_pct", 94)))
            self.sp_dw.setValue(int(s.get("disk_warn_pct", 85)))
            self.sp_dc.setValue(int(s.get("disk_crit_pct", 94)))
            self.sp_bl.setValue(int(s.get("battery_low_pct", 20)))
            self.sp_bw.setValue(int(s.get("battery_wear_warn_pct", 30)))
            self.sp_cd.setValue(int(s.get("notify_cooldown_sec", 300)))
            self.chk_quiet.setChecked(bool(s.get("quiet_hours_enabled", False)))
            self.ed_qs.setText(str(s.get("quiet_start", "22:00")))
            self.ed_qe.setText(str(s.get("quiet_end", "07:00")))
            self.chk_sound.setChecked(bool(s.get("notification_sound", False)))
            self.chk_hw.setChecked(bool(s.get("cat_hardware", True)))
            self.chk_sw.setChecked(bool(s.get("cat_software", True)))
            self.chk_sec.setChecked(bool(s.get("cat_security", True)))
            self.chk_sys.setChecked(bool(s.get("cat_system", True)))
            self.chk_scr.setChecked(bool(s.get("cat_screentime", True)))
            self.sp_daily_scr.setValue(int(s.get("daily_screen_limit_min", 0)))
            self.sp_cont_scr.setValue(int(s.get("continuous_session_min", 90)))
            self.ed_app_lim.setText(str(s.get("app_limits_json", "{}")))

        self.load(work, apply, done)

    def ack_selected(self):
        row = self.alert_tbl.selected_row()
        if not row:
            return
        aid = int(row[0])
        bg(lambda: T.acknowledge_alert(aid), lambda _: self.refresh())

    def ack_all(self):
        bg(lambda: T.acknowledge_alert(None), lambda _: self.refresh())

    def send_test(self):
        bg(
            lambda: (
                T.record_alert("INFORMATIONAL", "System", "Smart Notify Test Alert", "Manual verification notification triggered by user."),
                T.notify_desktop("SysInsight Smart Notify Test", "Desktop notification pipeline is active.", cooldown_sec=0),
            ),
            lambda _: self.refresh(),
        )

    def save_rules(self):
        raw_apps = self.ed_app_lim.text().strip() or "{}"
        try:
            parsed = json.loads(raw_apps)
            if not isinstance(parsed, dict):
                raise ValueError("JSON must be an object like {\"firefox\": 120}")
        except Exception as e:
            QMessageBox.warning(self, "Invalid App Limits JSON", str(e))
            return
        payload = {
            "temp_warn_c": self.sp_tw.value(),
            "temp_crit_c": self.sp_tc.value(),
            "temp_hysteresis_c": self.sp_th.value(),
            "ram_warn_pct": self.sp_rw.value(),
            "ram_crit_pct": self.sp_rc.value(),
            "disk_warn_pct": self.sp_dw.value(),
            "disk_crit_pct": self.sp_dc.value(),
            "battery_low_pct": self.sp_bl.value(),
            "battery_wear_warn_pct": self.sp_bw.value(),
            "notify_cooldown_sec": self.sp_cd.value(),
            "quiet_hours_enabled": self.chk_quiet.isChecked(),
            "quiet_start": self.ed_qs.text().strip() or "22:00",
            "quiet_end": self.ed_qe.text().strip() or "07:00",
            "notification_sound": self.chk_sound.isChecked(),
            "cat_hardware": self.chk_hw.isChecked(),
            "cat_software": self.chk_sw.isChecked(),
            "cat_security": self.chk_sec.isChecked(),
            "cat_system": self.chk_sys.isChecked(),
            "cat_screentime": self.chk_scr.isChecked(),
            "daily_screen_limit_min": self.sp_daily_scr.value(),
            "continuous_session_min": self.sp_cont_scr.value(),
            "app_limits_json": json.dumps(parsed),
        }
        self.cfg_msg.setText("Saving…")
        bg(lambda: T.save_settings(payload), lambda _: self.cfg_msg.setText("Smart Notify rules saved."))


class _StressBridge(QObject):
    progress = pyqtSignal(dict)


class BenchmarkPage(Page):
    title, icon, ttl = "Benchmarking", "⚡", 120

    def __init__(self, win):
        super().__init__(win)
        self.mode_box = QComboBox()
        for label, m in (("Quick Suite", "quick"), ("Full Suite", "full"), ("Advanced Suite", "advanced")):
            self.mode_box.addItem(label, m)
        self.run_btn = self.button("Run Benchmark Suite", self.run_suite, primary=True)
        self.ram_int_btn = self.button("RAM Pattern Check", self.run_ram_integrity)
        self.head(
            "Component Benchmarking & Controlled Stress Test",
            "Honest external/internal benchmarks with live telemetry capture + optional thermally-guarded stress test",
            self.mode_box, self.run_btn, self.ram_int_btn, self.button("Refresh History", self.refresh),
        )
        self.status = QLabel("Select a mode or run an individual component benchmark. Stress tests NEVER run automatically.")
        self.status.setObjectName("muted")
        self.outer.addWidget(self.status)

        ind_bar = QHBoxLayout()
        for lbl, key in (
            ("CPU Single", "cpu_single"), ("CPU Multi", "cpu_multi"),
            ("RAM Copy", "ram_copy"), ("RAM R/W", "ram_rw"),
            ("Storage", "storage"), ("Network", "network"), ("GPU", "gpu"),
        ):
            ind_bar.addWidget(self.button(lbl, lambda _=False, k=key: self.run_single(k)))
        ind_bar.addStretch(1)
        self.outer.addLayout(ind_bar)

        tabs = QTabWidget()

        # Tab 1: Visual Peak Comparison Bars + Detailed Results Table
        res_tab = QWidget()
        res_l = QVBoxLayout(res_tab)
        res_l.setContentsMargins(0, 4, 0, 0)
        res_l.setSpacing(10)
        self.peak_bars = PeakCompareWidget()
        res_l.addWidget(self.peak_bars)
        self.res_tbl = Table(
            ["Component", "Engine", "Score", "Unit", "Elapsed", "Peak Temp", "Clock", "Validity", "Prev", "Delta %", "Methodology & Limitations"],
            search=False, widths=[165, 165, 80, 60, 65, 80, 75, 110, 75, 75, 0],
        )
        res_l.addWidget(self.res_tbl, 1)

        self.hist_tbl = Table(["Timestamp", "Component", "Score", "Unit"], widths=[160, 220, 120, 0])

        # Controlled Stress Test tab with Live Thermal & Load Chart
        st_w = QWidget()
        st_l = QGridLayout(st_w)
        st_l.setContentsMargins(16, 16, 16, 16)
        st_l.setSpacing(10)
        self.st_dur = QSpinBox(); self.st_dur.setRange(5, 300); self.st_dur.setValue(20); self.st_dur.setSuffix(" s")
        self.st_tmax = QSpinBox(); self.st_tmax.setRange(70, 98); self.st_tmax.setValue(88); self.st_tmax.setSuffix(" °C safety cutoff")
        self.st_start = self.button("Start Controlled CPU Stress Test", self.start_stress, primary=True)
        self.st_cancel = self.button("Emergency / User Stop", self.cancel_stress)
        self.st_cancel.setObjectName("danger")
        self.st_cancel.setEnabled(False)
        self.st_live = QLabel("Idle — requires explicit confirmation before starting.")
        self.st_live.setObjectName("big")
        self.st_live.setWordWrap(True)
        self.st_chart = LiveMultiChart(
            "Controlled Stress Telemetry (CPU % & Temperature °C)",
            [("CPU Load", ACCENT, "%"), ("Temp", ORANGE, "°C")],
            fixed_max=110.0,
        )

        st_l.addWidget(QLabel("Stress Duration (max 300s):"), 0, 0)
        st_l.addWidget(self.st_dur, 0, 1)
        st_l.addWidget(QLabel("Automatic Thermal Cutoff:"), 1, 0)
        st_l.addWidget(self.st_tmax, 1, 1)
        st_btns = QHBoxLayout()
        st_btns.addWidget(self.st_start)
        st_btns.addWidget(self.st_cancel)
        st_btns.addStretch(1)
        st_l.addLayout(st_btns, 2, 0, 1, 2)
        st_l.addWidget(self.st_live, 3, 0, 1, 2)
        st_l.addWidget(framed(self.st_chart), 4, 0, 1, 2)
        st_l.setRowStretch(5, 1)

        tabs.addTab(res_tab, "Latest Run Comparison")
        tabs.addTab(self.hist_tbl, "Benchmark History (SQLite)")
        tabs.addTab(st_w, "Controlled Stress Test (Safety-Guarded)")
        self.outer.addWidget(tabs, 1)

        self._last_results: list[dict] = []
        self._stress_cancel = threading.Event()
        self._stress_bridge = _StressBridge()
        self._stress_bridge.progress.connect(self._on_stress_progress)

    def _populate_results(self, r: dict):
        self._last_results = r.get("results", [])
        self.status.setText(f"Benchmark ({r.get('mode', 'custom')}) completed at {r['ran_at']}.")
        rows = []
        for x in self._last_results:
            dp = f"{'+' if x['delta_pct'] >= 0 else ''}{x['delta_pct']}%" if x.get("delta_pct") is not None else "baseline"
            pt = f"{x['peak_temp_c']:.1f}°C" if x.get("peak_temp_c") is not None else "-"
            clk = f"{x['clock_mhz']:.0f} MHz" if x.get("clock_mhz") else "-"
            rows.append([
                x["component"], x.get("engine", "Internal"), x["score"], x["unit"],
                f"{x['elapsed_s']}s", pt, clk, x.get("validity", "Valid"),
                x["previous_score"] if x.get("previous_score") is not None else "-",
                dp, f"{x['methodology']} | Limit: {x.get('limitations', '')}",
            ])
        self.res_tbl.set_rows(rows)
        self.refresh()
        ha_idx = self.win.page_index.get("Health Analysis")
        if ha_idx is not None:
            self.win.pages[ha_idx].refresh(force=True)

    def run_suite(self):
        mode = self.mode_box.currentData() or "quick"
        self.run_btn.setEnabled(False)
        self.status.setText(f"Running '{mode}' benchmark suite with live thermal/clock monitoring…")

        def apply(r):
            self.run_btn.setEnabled(True)
            if r:
                self._populate_results(r)

        self.load(lambda: B.run_suite(mode=mode), apply)

    def run_single(self, key: str):
        self.run_btn.setEnabled(False)
        self.status.setText(f"Running single component benchmark '{key}'…")

        def apply(r):
            self.run_btn.setEnabled(True)
            if r:
                self._populate_results(r)

        self.load(lambda: B.run_suite(components=[key], mode="individual"), apply)

    def run_ram_integrity(self):
        if QMessageBox.question(
            self, "Confirm RAM Bit-Pattern Test",
            "Run a bounded 32 MB userspace memory pattern check (0xAA/0x55/0xFF/0x00)?\n"
            "Note: This tests free userspace pages only; full physical DIMM testing requires Memtest86+."
        ) != QMessageBox.StandardButton.Yes:
            return
        self.status.setText("Running bounded 32 MB RAM pattern check…")

        def apply(res):
            self._populate_results({"mode": "ram-integrity", "ran_at": time.strftime("%Y-%m-%d %H:%M:%S"), "results": [res]})

        self.load(lambda: B.bench_ram_integrity(32, confirmed=True), apply)

    def start_stress(self):
        dur = self.st_dur.value()
        tmax = float(self.st_tmax.value())
        if QMessageBox.warning(
            self, "Confirm Controlled CPU Stress Test",
            f"This will saturate all CPU cores for up to {dur} seconds.\n"
            f"Thermal safety stop is armed at {tmax:.0f}°C, and you can cancel anytime.\n\nProceed?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        self._stress_cancel.clear()
        self.st_start.setEnabled(False)
        self.st_cancel.setEnabled(True)
        self.st_live.setText("Starting thermally-guarded CPU stress test…")

        def work():
            return B.run_stress_test(
                duration_sec=dur,
                max_temp_c=tmax,
                cancel_event=self._stress_cancel,
                progress_cb=lambda info: self._stress_bridge.progress.emit(info),
            )

        def done(res):
            self.st_start.setEnabled(True)
            self.st_cancel.setEnabled(False)
            if res:
                self.st_live.setText(
                    f"Result: {res['aborted_reason']} · Duration {res['duration_s']}s · "
                    f"Peak Temp {res.get('peak_temp_c')}°C · Throttle delta {res['throttled_events']}"
                )

        bg(work, done)

    def cancel_stress(self):
        self._stress_cancel.set()
        self.st_live.setText("Cancelling stress test safely…")

    def _on_stress_progress(self, info: dict):
        self.st_chart.push(info.get("cpu_pct") or 0.0, info.get("temp_c") or 0.0)
        self.st_live.setText(
            f"Running: {info['elapsed_s']:.1f}/{info['duration_s']}s · CPU {info['cpu_pct']:.0f}% · "
            f"Temp {info.get('temp_c') or 'n/a'}°C (Peak {info.get('peak_temp_c') or 'n/a'}°C) · "
            f"Clock {info.get('clock_mhz') or 'n/a'} MHz"
        )

    def refresh(self, done=None):
        def apply(hist):
            self.hist_tbl.set_rows([[
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(h["ts"])),
                h["component"], h["score"], h["unit"],
            ] for h in hist])
            if self._last_results:
                self.peak_bars.set_results(self._last_results, hist)
            elif hist:
                latest_by_comp = []
                seen = set()
                for h in hist:
                    if h["component"] not in seen:
                        seen.add(h["component"])
                        latest_by_comp.append({
                            "component": h["component"],
                            "score": h["score"],
                            "unit": h["unit"],
                            "delta_pct": None,
                        })
                self.peak_bars.set_results(latest_by_comp, hist)
        self.load(lambda: T.query_benchmarks(60), apply, done)


class DiagnosticsPage(Page):
    title, icon, ttl = "Diagnostic Center", "🧠", 120

    def __init__(self, win):
        super().__init__(win)
        self.head(
            "Intelligent Diagnostic Center & Hardware Test Library",
            "Synthesized cross-subsystem diagnostics + 8-tier on-demand diagnostic test runner & cooling physical checklist",
            self.button("Run Selected Test", self.run_selected_test),
            self.button("Run Diagnostics", self.refresh, primary=True),
        )
        self.summary_lbl = QLabel("Waiting for diagnostic synthesis…")
        self.summary_lbl.setObjectName("h2")
        self.summary_lbl.setWordWrap(True)
        self.outer.addWidget(self.summary_lbl)

        tabs = QTabWidget()
        self.tbl = Table(["Category", "Severity", "Finding", "Explanation", "Evidence", "Recommendation"],
                         widths=[140, 100, 220, 260, 180, 0])
        self.test_tbl = Table(
            ["Test ID", "Component", "Tier", "Test Name", "Availability", "Last Result", "Evidence / Limitations"],
            widths=[90, 100, 185, 230, 150, 180, 0],
        )
        self.cool_kv = KV()
        tabs.addTab(self.tbl, "Synthesized Findings")
        tabs.addTab(self.test_tbl, "Hardware Test Library (8 Tiers)")
        tabs.addTab(self.cool_kv, "Cooling Physical Evaluation && Checklist")
        self.outer.addWidget(tabs, 1)
        self._test_results: dict[str, dict] = {}

    def refresh(self, done=None):
        def work():
            health_rep = H.evaluate_all(allow_prompt=False)
            return {
                "diag": D.run_diagnostics(allow_prompt=False, health=health_rep),
                "tests": DT.list_tests(),
                "health": health_rep,
            }

        def apply(res):
            r = res["diag"]
            hs = r["health_summary"]
            self.summary_lbl.setText(f"{hs.get('is_healthy', '')}  |  First Action: {hs.get('investigate_first', '')}")
            diags = r["diagnostics"]
            self.tbl.set_rows(
                [[x["category"], x["severity"], x["title"], x["explanation"], x["evidence"], x["recommendation"]] for x in diags],
                [x["severity"] for x in diags],
            )
            self._tests_catalog = res["tests"]
            self._render_tests()
            ca = res["health"].get("cooling_assessment", {})
            self.cool_kv.set({
                "Cooling Condition": ca.get("condition", "Unknown"),
                "Explanation": ca.get("explanation", ""),
                "Manual Inspection Checklist": " | ".join(ca.get("manual_checklist", [])),
                "Software Limitation Note": "Software infers paste/airflow health from temp vs load, 24h peaks, fan RPM, and throttle counters. Always confirm physically before opening chassis.",
            })

        def on_err(err):
            self.summary_lbl.setText(f"Diagnostics failed: {err}")

        self.load(work, apply, done, on_error=on_err)

    def _render_tests(self):
        rows, lv = [], []
        for t in getattr(self, "_tests_catalog", []):
            prev = self._test_results.get(t["id"])
            res_str = f"[{prev['status']}] {prev['result']}" if prev else "Not run"
            ev_str = f"{prev['evidence']} ({prev['limitation']})" if prev else "Click 'Run Selected Test'"
            rows.append([t["id"], t["component"], t["category"], t["name"], t["availability"], res_str, ev_str])
            lv.append(prev["status"] if prev else None)
        self.test_tbl.set_rows(rows, lv)

    def run_selected_test(self):
        row = self.test_tbl.selected_row()
        if not row:
            return
        tid = row[0]
        if tid == "disp_pix":
            DisplayVisualTestDialog(self).exec()
            return
        if tid in ("cpu_stress", "ram_pattern"):
            self.win.go_to("Benchmarking")
            return
        self.summary_lbl.setText(f"Running diagnostic test '{tid}'…")

        def apply(res):
            if res:
                self._test_results[tid] = res
                self._render_tests()
                self.summary_lbl.setText(f"Test {tid}: [{res['status']}] {res['result']}")

        bg(lambda: DT.run_test(tid, allow_prompt=False), apply)


class SettingsPage(Page):
    title, icon, ttl = "Settings", "⚙", 60

    def __init__(self, win):
        super().__init__(win)
        self.head("Settings, Reports & App Overhead", "Configure telemetry intervals, retention, privileged helper & HTML report generation")
        card = QFrame()
        card.setObjectName("card")
        g = QGridLayout(card)
        g.setContentsMargins(20, 18, 20, 18)
        g.setSpacing(12)

        self.sp_interval = QSpinBox(); self.sp_interval.setRange(10, 3600); self.sp_interval.setSuffix(" s")
        self.sp_ret = QSpinBox(); self.sp_ret.setRange(1, 365); self.sp_ret.setSuffix(" days")
        self.sp_warn = QSpinBox(); self.sp_warn.setRange(50, 110); self.sp_warn.setSuffix(" °C")
        self.sp_crit = QSpinBox(); self.sp_crit.setRange(60, 115); self.sp_crit.setSuffix(" °C")
        self.sp_bat = QSpinBox(); self.sp_bat.setRange(5, 50); self.sp_bat.setSuffix(" %")
        self.chk_notif = QCheckBox("Enable desktop Smart Notify alerts (notify-send)")
        self.chk_inet = QCheckBox("Allow internet checks (DNS lookup of deb.debian.org + ping 1.1.1.1). OFF = SysInsight never contacts the internet")
        self.chk_bg = QCheckBox("Record history in the background (starts at login). OFF by default: nothing runs at startup")
        self.lbl_overhead = QLabel("Measuring SysInsight self-overhead…")
        self.lbl_overhead.setObjectName("mono_muted")

        g.addWidget(QLabel("Background telemetry sampling interval:"), 0, 0); g.addWidget(self.sp_interval, 0, 1)
        g.addWidget(QLabel("SQLite history retention period:"), 1, 0); g.addWidget(self.sp_ret, 1, 1)
        g.addWidget(QLabel("Temperature warning threshold:"), 2, 0); g.addWidget(self.sp_warn, 2, 1)
        g.addWidget(QLabel("Temperature critical threshold:"), 3, 0); g.addWidget(self.sp_crit, 3, 1)
        g.addWidget(QLabel("Low battery warning threshold:"), 4, 0); g.addWidget(self.sp_bat, 4, 1)
        g.addWidget(self.chk_notif, 5, 0, 1, 2)
        g.addWidget(self.chk_inet, 6, 0, 1, 2)
        g.addWidget(self.chk_bg, 7, 0, 1, 2)
        g.addWidget(QLabel("SysInsight App Resource Footprint:"), 8, 0); g.addWidget(self.lbl_overhead, 8, 1)

        btns = QHBoxLayout()
        btns.addWidget(self.button("Save Settings", self.save, primary=True))
        btns.addWidget(self.button("Unlock Privileged Diagnostics", win.unlock_root))
        btns.addWidget(self.button("Export Technical Report", lambda: win.export_report(mode="technical")))
        btns.addWidget(self.button("Export Customer Report", lambda: win.export_report(mode="customer")))
        btns.addWidget(self.button("Clear Privileged Cache", self.clear_cache))
        btns.addWidget(self.button("Prune Old History Now", self.prune))
        btns.addStretch(1)
        g.addLayout(btns, 7, 0, 1, 2)

        self.msg = QLabel("")
        self.msg.setObjectName("muted")
        g.addWidget(self.msg, 8, 0, 1, 2)
        self.outer.addWidget(card)
        self.outer.addStretch(1)

    def on_sample(self, s):
        self.lbl_overhead.setText(f"CPU: {s.get('self_cpu', 0.0):.1f}% · RAM RSS: {C.fmt_bytes(s.get('self_rss', 0))}")

    def refresh(self, done=None):
        def apply(s):
            self.sp_interval.setValue(int(s.get("telemetry_interval_sec", 30)))
            self.sp_ret.setValue(int(s.get("retention_days", 30)))
            self.sp_warn.setValue(int(s.get("temp_warn_c", 80)))
            self.sp_crit.setValue(int(s.get("temp_crit_c", 92)))
            self.sp_bat.setValue(int(s.get("battery_low_pct", 20)))
            self.chk_notif.setChecked(bool(s.get("desktop_notifications", s.get("notifications_enabled", True))))
            self.chk_inet.setChecked(bool(s.get("allow_internet_checks", False)))
            self.chk_bg.setChecked(T.background_logging_enabled())
        self.load(T.get_settings, apply, done)

    def save(self):
        payload = {
            "telemetry_interval_sec": self.sp_interval.value(),
            "retention_days": self.sp_ret.value(),
            "temp_warn_c": self.sp_warn.value(),
            "temp_crit_c": self.sp_crit.value(),
            "battery_low_pct": self.sp_bat.value(),
            "desktop_notifications": self.chk_notif.isChecked(),
            "allow_internet_checks": self.chk_inet.isChecked(),
        }
        self.msg.setText("Saving settings…")
        want_bg = self.chk_bg.isChecked()

        def work():
            T.save_settings(payload)
            return T.set_background_logging(want_bg) if want_bg != T.background_logging_enabled() else ""
        bg(work, lambda note: self.msg.setText(("Settings saved. " + (note or "")).strip()))

    def clear_cache(self):
        PH.clear_cache()
        self.msg.setText("Privileged session cache cleared.")

    def prune(self):
        days = self.sp_ret.value()
        self.msg.setText("Pruning old history…")
        bg(lambda: T.prune_history(days), lambda n: self.msg.setText(f"Pruned {n or 0} expired row(s) from SQLite history."))


# ----------------------------------------------------------------------------- main window
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"SysInsight Extreme v{VERSION}")
        self.resize(1460, 920)
        self.scanning = False
        self.pending = 0
        central = QWidget()
        h = QHBoxLayout(central)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        # Sticky dark sidebar matching TSX App.tsx
        side = QFrame()
        side.setObjectName("sidebar")
        side.setFixedWidth(252)
        sv = QVBoxLayout(side)
        sv.setContentsMargins(14, 16, 14, 14)
        sv.setSpacing(6)

        logo = QLabel("SysInsight Extreme")
        logo.setObjectName("logo")
        try:
            host = socket.gethostname()
        except Exception:
            host = "linux-host"
        sub = QLabel(f"v{VERSION} · {host}")
        sub.setObjectName("muted")
        sv.addWidget(logo)
        sv.addWidget(sub)
        sv.addSpacing(6)
        sv.addWidget(hline())
        sv.addSpacing(4)

        nav_inner = QWidget()
        nav_inner.setStyleSheet(f"background: {SIDEBAR_BG};")
        nav_lay = QVBoxLayout(nav_inner)
        nav_lay.setContentsMargins(0, 0, 2, 0)
        nav_lay.setSpacing(3)

        self.stack = QStackedWidget()
        import ui_xtreme as X          # extreme pages reuse this module's widgets, so import late
        classes = [
            DashboardPage, HealthAnalysisPage, X.InsightsPage, HardwarePage, X.IdentityPage, ArchitecturePage,
            SensorsPage, X.SensorMonitorPage, HistoryPage, BatteryPage, NetworkPage, DevicesPage,
            PortsPage, ProcessesPage, StartupPage, StoragePage, SoftwarePage,
            UsagePage, DeepInfoPage, SecurityPage, SmartNotifyPage,
            BenchmarkPage, X.NativeBenchPage, X.StressLabPage, DiagnosticsPage, SettingsPage,
        ]
        self.pages: list[Page] = []
        self.nav: list[QPushButton] = []
        self.page_index: dict[str, int] = {}
        for i, cls in enumerate(classes):
            page = cls(self)
            self.pages.append(page)
            self.page_index[page.title] = i
            self.stack.addWidget(page)
            b = QPushButton(f"  {page.icon}   {page.title}".replace("&", "&&"))
            b.setObjectName("nav")
            b.setCheckable(True)
            b.setAutoExclusive(True)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.clicked.connect(lambda _=False, idx=i: self._select_page(idx))
            nav_lay.addWidget(b)
            self.nav.append(b)
        nav_lay.addStretch(1)
        self.nav[0].setChecked(True)

        nav_scroll = scroll_wrap(nav_inner)
        nav_scroll.setStyleSheet(f"background: {SIDEBAR_BG};")
        sv.addWidget(nav_scroll, 1)

        sv.addWidget(hline())
        sv.addSpacing(4)
        hp_row = QHBoxLayout()
        hp_lbl = QLabel("PC Health"); hp_lbl.setObjectName("muted")
        self.side_health_badge = StatusBadge("UNKNOWN", "Evaluating")
        hp_row.addWidget(hp_lbl); hp_row.addStretch(1); hp_row.addWidget(self.side_health_badge)
        sv.addLayout(hp_row)

        self.unlock_side_btn = QPushButton("Root Admin Active" if os.geteuid() == 0 else "Unlock Root Telemetry")
        if os.geteuid() == 0:
            self.unlock_side_btn.setEnabled(False)
            self.unlock_side_btn.setStyleSheet(
                f"color: {GREEN}; background: rgba(34,197,94,0.12); border: 1px solid rgba(34,197,94,0.4); font-weight: 600;"
            )
            self.unlock_side_btn.setToolTip("SysInsight Extreme is running with full root administrator privileges.")
        else:
            self.unlock_side_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            self.unlock_side_btn.clicked.connect(self.unlock_root)
        sv.addWidget(self.unlock_side_btn)

        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.status = QLabel("Ready · Root Admin & live sensors active" if os.geteuid() == 0 else "Ready · live sensors active")
        self.status.setObjectName("muted")
        self.status.setWordWrap(True)
        sv.addWidget(self.progress)
        sv.addWidget(self.status)

        # Right main pane: Top breadcrumb bar + stacked pages
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.setSpacing(0)

        topbar = QFrame()
        topbar.setObjectName("topbar")
        topbar.setFixedHeight(54)
        tb = QHBoxLayout(topbar)
        tb.setContentsMargins(24, 8, 24, 8)
        tb.setSpacing(10)

        c_app = QLabel(f"SysInsight Extreme v{VERSION}"); c_app.setObjectName("crumb_app")
        c_sep = QLabel("/"); c_sep.setObjectName("crumb_sep")
        self.crumb_page = QLabel("Dashboard"); self.crumb_page.setObjectName("crumb_page")
        tb.addWidget(c_app); tb.addWidget(c_sep); tb.addWidget(self.crumb_page)
        tb.addStretch(1)

        self.top_live_pill = QLabel("CPU --% · Net --")
        self.top_live_pill.setObjectName("mono_muted")
        tb.addWidget(self.top_live_pill)
        tb.addSpacing(8)

        export_btn = QPushButton("Export Report ▾")
        export_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        exp_menu = QMenu(export_btn)
        exp_menu.addAction("Technical HTML Report (Full)", lambda: self.export_report(mode="technical", lan=False))
        exp_menu.addAction("Customer-Facing HTML Report (Masked)", lambda: self.export_report(mode="customer", lan=False))
        exp_menu.addAction("Technical Report + Authorized LAN Scan", lambda: self.export_report(mode="technical", lan=True))
        export_btn.setMenu(exp_menu)
        tb.addWidget(export_btn)

        self.scan_btn = QPushButton("⟳  Run Full Scan")
        self.scan_btn.setObjectName("primary")
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self.full_scan)
        tb.addWidget(self.scan_btn)

        rv.addWidget(topbar)
        rv.addWidget(self.stack, 1)

        h.addWidget(side)
        h.addWidget(right, 1)
        self.setCentralWidget(central)
        self.stack.currentChanged.connect(self._on_tab_changed)

        self.sampler = Sampler()
        self.sampler.sample.connect(self.on_sample)
        self.sampler.start()

    def _select_page(self, idx: int):
        self.stack.setCurrentIndex(idx)

    def _on_tab_changed(self, idx: int):
        if 0 <= idx < len(self.pages):
            self.crumb_page.setText(self.pages[idx].title)
            self.pages[idx].on_show()

    def go_to(self, page_title: str):
        idx = self.page_index.get(page_title)
        if idx is not None:
            self.nav[idx].setChecked(True)
            self.stack.setCurrentIndex(idx)

    def on_sample(self, s):
        mt = s.get("max_temp")
        t_str = f" · {mt:.0f}°C" if mt is not None else ""
        self.top_live_pill.setText(f"CPU {s['cpu']:.0f}%{t_str} · ↓ {C.fmt_bitrate(s['down'])}")
        for p in self.pages:
            p.on_sample(s)

    def set_health_report(self, rep: dict):
        self.side_health_badge.set_status(rep.get("overall_status", "UNKNOWN"))
        self.pages[0].set_health_report(rep)

    def unlock_root(self):
        if os.geteuid() == 0:
            self.status.setText("Root privileges already active. Recalculating health…")
            self.pages[self.page_index["Health Analysis"]].refresh(force=True)
            return
        self.status.setText("Requesting privileged helper authorization…")

        def work():
            import glob as _g
            devs = [d for d in _g.glob("/dev/sd?") + _g.glob("/dev/nvme?n?")]
            PH.unlock_all(devs)          # ONE password prompt primes every privileged read
            dmi = PH.run_privileged("dmidecode_memory", ttl=600.0)
            sysd = PH.run_privileged("dmidecode_system", ttl=600.0)
            smart = C.smart_details(allow_prompt=True)
            pmu = A.hardware_pmu_counters(allow_prompt=True)
            return {"dmi_ok": dmi.get("ok"), "sys_ok": sysd.get("ok"), "smart": len(smart), "pmu": pmu.get("available")}

        def apply(r):
            if r and (r["dmi_ok"] or r["sys_ok"]):
                self.status.setText("Privileged diagnostics unlocked & cached. Recalculating health…")
                self.pages[self.page_index["Health Analysis"]].refresh(force=True)
            else:
                self.status.setText("Privileged helper unavailable or cancelled.")
        bg(work, apply)

    def startup_refresh(self):
        """Lightweight startup refresh: populate Dashboard Health, Smart Notify & Settings without freezing GUI."""
        self.status.setText("Evaluating 16-component health baseline…")
        targets = [
            self.pages[self.page_index["Health Analysis"]],
            self.pages[self.page_index["Smart Notify"]],
            self.pages[self.page_index["Settings"]],
        ]
        self._run_queue(targets, done_msg="Baseline ready · click any tab or 'Run Full Scan'")

    def full_scan(self):
        if self.scanning:
            return
        priority = {
            "Health Analysis": 0, "Smart Notify": 1, "Battery": 2, "Network": 3, "Storage": 4,
            "Settings": 5, "Hardware": 6, "Security": 7, "Processes": 8,
            "Hardware Architecture": 9, "Startup & Boot": 10, "Software": 11,
            "History": 12, "App usage": 13, "Deep Information": 14,
            "Diagnostic Center": 15, "Benchmarking": 16, "Sensors": 17,
        }
        target_pages = sorted(
            [p for p in self.pages if p.title not in ("Devices", "Dashboard")],
            key=lambda p: priority.get(p.title, 99),
        )
        self._run_queue(target_pages, done_msg="Full scan finished")

    def _run_queue(self, target_pages: list[Page], done_msg: str):
        if self.scanning:
            return
        self.scanning = True
        self.t0 = time.time()
        self._done_msg = done_msg
        self._scan_queue = collections.deque(target_pages)
        self._in_flight = 0
        self.pending = len(target_pages)
        self.progress.setMaximum(max(1, self.pending))
        self.progress.setValue(0)
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("Scanning…")
        self._pump_scan()

    def _pump_scan(self):
        while self._scan_queue and self._in_flight < 2:
            page = self._scan_queue.popleft()
            self._in_flight += 1
            page.refresh(self._one_done)

    def _one_done(self):
        self._in_flight = max(0, getattr(self, "_in_flight", 1) - 1)
        self.pending -= 1
        self.progress.setValue(self.progress.maximum() - max(0, self.pending))
        if self._scan_queue:
            QTimer.singleShot(35, self._pump_scan)
        elif self.pending <= 0:
            self.scanning = False
            self.scan_btn.setEnabled(True)
            self.scan_btn.setText("⟳  Run Full Scan")
            self.status.setText(f"{self._done_msg} ({time.time() - self.t0:.1f}s · {time.strftime('%H:%M')})")

    def export_report(self, mode: str = "technical", lan: bool = False):
        self.status.setText(f"Generating {mode} HTML report…")
        mask = (mode == "customer")

        def done(path):
            if path:
                self.status.setText(f"Report saved:\n{path}")
                if os.geteuid() == 0 and T.USER_NAME and T.USER_NAME != "root" and shutil.which("runuser"):
                    uenv = []
                    if os.environ.get("DISPLAY"):
                        uenv.append(f"DISPLAY={os.environ['DISPLAY']}")
                    if os.environ.get("WAYLAND_DISPLAY"):
                        uenv.append(f"WAYLAND_DISPLAY={os.environ['WAYLAND_DISPLAY']}")
                    rt_dir = os.environ.get("SYSINSIGHT_RUNTIME_DIR") or f"/run/user/{T.TARGET_UID}"
                    uenv.append(f"XDG_RUNTIME_DIR={rt_dir}")
                    bus = f"unix:path=/run/user/{T.TARGET_UID}/bus"
                    if os.path.exists(f"/run/user/{T.TARGET_UID}/bus"):
                        uenv.append(f"DBUS_SESSION_BUS_ADDRESS={bus}")
                    try:
                        subprocess.Popen(
                            ["runuser", "-u", T.USER_NAME, "--", "env", *uenv, "xdg-open", path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                        )
                        return
                    except Exception:
                        pass
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))
            else:
                self.status.setText("Report generation failed.")
        bg(lambda: R.generate(lan=lan, mode=mode, mask_sensitive=mask), done)

    def closeEvent(self, e):
        for p in self.pages:
            if hasattr(p, "stop_all"):
                p.stop_all()            # never leave stress-test burner processes running
        try:
            import sensor_engine as SE
            SE.shared().stop()
        except Exception:
            pass
        if getattr(self, "tray", None):
            self.tray.hide()
        self.sampler.requestInterruption()
        self.sampler.wait(3000)
        for p in self.pages:
            if hasattr(p, "timer"):
                p.timer.stop()
        QThreadPool.globalInstance().waitForDone(3000)
        super().closeEvent(e)


def _setup_tray(app, w):
    """Tray icon with a live tooltip (CPU temp, fan, load). Optional: silently skipped if no tray exists."""
    from PyQt6.QtGui import QAction, QIcon
    from PyQt6.QtWidgets import QMenu, QSystemTrayIcon
    import sensor_engine as SE
    if not QSystemTrayIcon.isSystemTrayAvailable():
        return
    icon = QIcon.fromTheme("utilities-system-monitor") or app.windowIcon()
    tray = QSystemTrayIcon(icon, w)
    menu = QMenu()
    act_show = QAction("Show SysInsight", menu)
    act_show.triggered.connect(lambda: (w.showNormal(), w.raise_(), w.activateWindow()))
    act_quit = QAction("Quit", menu)
    act_quit.triggered.connect(app.quit)
    menu.addAction(act_show)
    menu.addSeparator()
    menu.addAction(act_quit)
    tray.setContextMenu(menu)
    tray.activated.connect(lambda r: act_show.trigger() if r == QSystemTrayIcon.ActivationReason.Trigger else None)

    def tip():
        m = SE.shared().metrics()
        bits = []
        if "cpu_temp" in m:
            bits.append(f"CPU {m['cpu_temp']:.0f}°C")
        if "gpu_temp" in m:
            bits.append(f"GPU {m['gpu_temp']:.0f}°C")
        fan = m.get("fan_cpu", m.get("fan_any"))
        if fan is not None:
            bits.append(f"fan {fan:.0f} RPM")
        if "cpu_pct" in m:
            bits.append(f"load {m['cpu_pct']:.0f}%")
        tray.setToolTip("SysInsight · " + (" · ".join(bits) or "sensors starting…"))
    t = QTimer(w)
    t.timeout.connect(tip)
    t.start(2000)
    tip()
    tray.show()
    w.tray, w._tray_timer = tray, t


def main():
    global _disp
    app = QApplication(sys.argv)
    app.setApplicationName(f"SysInsight Extreme v{VERSION}")
    app.setStyleSheet(QSS)
    _disp = _Dispatcher()
    QThreadPool.globalInstance().setMaxThreadCount(4)
    T.start_embedded()
    import sensor_engine as SE
    SE.shared().start()
    w = MainWindow()
    w.show()
    _setup_tray(app, w)
    QTimer.singleShot(250, w.startup_refresh)
    if os.environ.get("SYSINSIGHT_SMOKE"):
        def finish():
            print("SMOKE: scanning =", w.scanning, "pending =", w.pending, "pages =", len(w.pages))
            for i in range(len(w.pages)):
                w.stack.setCurrentIndex(i)
                app.processEvents()
                w.grab().save(f"/tmp/sysinsight_smoke_{i}.png")
            app.quit()
        QTimer.singleShot(int(os.environ["SYSINSIGHT_SMOKE"]) * 1000, finish)
    sys.exit(app.exec())
