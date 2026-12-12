# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Extreme v0.2.0 usage, telemetry history, Smart Notify persistence & device tracking.

Stores data in SQLite using WAL mode and safe timeouts to prevent corruption
and minimize disk writes. Implements safe schema migrations preserving existing
v0.0.1 user data. Runs either embedded inside the GUI or headless via
`sysinsight --tracker`. Protected by an exclusive fcntl lock.
"""
from __future__ import annotations

import fcntl
import json
import os
import pwd
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import date, timedelta
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None


def _resolve_user_context() -> tuple[str, int, int, Path, Path]:
    """Resolve the real desktop user even when the GUI runs elevated as root via pkexec/sudo."""
    euid = os.geteuid()
    uid_env = os.environ.get("SYSINSIGHT_UID") or os.environ.get("PKEXEC_UID") or os.environ.get("SUDO_UID") or ""
    gid_env = os.environ.get("SYSINSIGHT_GID") or os.environ.get("SUDO_GID") or ""
    home_env = os.environ.get("SYSINSIGHT_USER_HOME") or ""
    user_env = os.environ.get("SYSINSIGHT_USER") or os.environ.get("SUDO_USER") or os.environ.get("USER") or ""
    xdg_env = os.environ.get("SYSINSIGHT_XDG_DATA_HOME") or ""

    uid = int(uid_env) if uid_env.isdigit() else os.getuid()
    gid = int(gid_env) if gid_env.isdigit() else os.getgid()
    home_path: Path | None = Path(home_env) if home_env else None
    user_name = user_env

    if euid == 0 and uid > 0:
        try:
            pw = pwd.getpwuid(uid)
            user_name = user_name or pw.pw_name
            gid = int(gid_env) if gid_env.isdigit() else pw.pw_gid
            if not home_path:
                home_path = Path(pw.pw_dir)
        except Exception:
            pass
    elif euid == 0 and user_name and user_name != "root":
        try:
            pw = pwd.getpwnam(user_name)
            uid = pw.pw_uid
            gid = pw.pw_gid
            if not home_path:
                home_path = Path(pw.pw_dir)
        except Exception:
            pass

    if not home_path:
        home_path = Path.home()
    if not user_name:
        try:
            user_name = pwd.getpwuid(uid).pw_name
        except Exception:
            user_name = "user"
    data_base = Path(xdg_env) if xdg_env else Path(os.environ.get("XDG_DATA_HOME") or (home_path / ".local/share"))
    return user_name, uid, gid, home_path, data_base


USER_NAME, TARGET_UID, TARGET_GID, USER_HOME, _DATA_BASE = _resolve_user_context()
DATA = _DATA_BASE / "sysinsight"
DB = DATA / "usage.db"
LOCK = DATA / "tracker.lock"


def ensure_user_owned(path: str | Path) -> None:
    """When running as root for a desktop user, keep created DB/report files user-owned so --tracker never hits PermissionError."""
    if os.geteuid() != 0 or TARGET_UID <= 0:
        return
    try:
        p = Path(path)
        if p.exists():
            os.chown(p, TARGET_UID, TARGET_GID)
    except Exception:
        pass


def _ensure_data_dir() -> None:
    if not DATA.exists():
        # Ensure parent ~/.local/share isn't left root-owned if freshly created
        for anc in reversed(list(DATA.parents)):
            if not anc.exists():
                try:
                    anc.mkdir(parents=True, exist_ok=True)
                    ensure_user_owned(anc)
                except Exception:
                    break
        DATA.mkdir(parents=True, exist_ok=True)
    ensure_user_owned(DATA)

TELEMETRY_INTERVAL = 30   # seconds between historical samples (configurable)
USAGE_INTERVAL = 10       # seconds between app-usage checks
IDLE_LIMIT = 120          # seconds without user input = idle
DEFAULT_RETENTION_DAYS = 30

IGNORE_PREFIX = (
    "gnome-", "at-spi", "ibus", "dconf", "xdg-", "gvfs", "pipewire", "pulseaudio",
    "wireplumber", "dbus", "gsd-", "evolution-", "tracker-", "localsearch", "goa-",
    "gjs", "xwayland", "xorg", "ssh-agent", "snapd-desktop", "update-notifier",
    "zorin-", "touchegg", "sysinsight", "python", "xdotool", "systemd", "(sd-pam)",
    "gdm", "bash", "sh", "fcitx", "xembedsniproxy", "polkit", "colord", "gcr-",
    "obex", "bluetoothd", "mutter", "kwin", "openrgb",
)

_DB_LOCK = threading.RLock()
_SCHEMA_READY = False


def _ensure_columns(conn: sqlite3.Connection, table: str, cols: dict[str, str]) -> None:
    existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for name, col_def in cols.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {col_def}")


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=2500")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS usage("
        "day TEXT, kind TEXT, name TEXT, seconds REAL, "
        "PRIMARY KEY(day, kind, name))"
    )
    conn.execute("CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS telemetry_samples("
        "ts REAL PRIMARY KEY, cpu_pct REAL, gpu_pct REAL, mem_pct REAL, swap_pct REAL, "
        "max_temp_c REAL, fan_rpm REAL, battery_pct REAL, disk_r_bps REAL, disk_w_bps REAL, "
        "net_down_bps REAL, net_up_bps REAL, load_1m REAL, throttled INTEGER, "
        "health_score REAL, perf_score REAL)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tel_ts ON telemetry_samples(ts)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sensor_history("
        "ts REAL, sensor_key TEXT, value REAL, "
        "PRIMARY KEY(ts, sensor_key))"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sens_key_ts ON sensor_history(sensor_key, ts)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS health_history("
        "ts REAL PRIMARY KEY, overall_health REAL, overall_perf REAL, "
        "confidence TEXT, components_json TEXT, findings_json TEXT)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_health_ts ON health_history(ts)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS benchmark_history("
        "ts REAL PRIMARY KEY, component TEXT, score REAL, unit TEXT, "
        "details_json TEXT)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_bench_comp_ts ON benchmark_history(component, ts)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS device_history("
        "device_key TEXT PRIMARY KEY, kind TEXT, name TEXT, vendor TEXT, "
        "identifier TEXT, first_seen REAL, last_seen REAL, seen_count INTEGER, "
        "last_meta_json TEXT)"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS alerts("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, severity TEXT, "
        "category TEXT, title TEXT, detail TEXT)"
    )
    # Safe v0.2.0 migration for alerts acknowledgment, rule tracking, and recovery events
    _ensure_columns(conn, "alerts", {
        "rule_key": "TEXT DEFAULT ''",
        "acknowledged": "INTEGER DEFAULT 0",
        "ack_ts": "REAL",
        "resolved": "INTEGER DEFAULT 0",
    })
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS system_events("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, "
        "summary TEXT, meta_json TEXT)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON system_events(ts)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS stress_runs("
        "ts REAL PRIMARY KEY, kind TEXT, seconds INTEGER, result_json TEXT)"
    )


@contextmanager
def db():
    global _SCHEMA_READY
    with _DB_LOCK:
        _ensure_data_dir()
        conn = sqlite3.connect(DB, timeout=5)
        if not _SCHEMA_READY:
            _init_schema(conn)
            _SCHEMA_READY = True
        else:
            conn.execute("PRAGMA busy_timeout=2500")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
            for suffix in ("", "-wal", "-shm"):
                ensure_user_owned(Path(str(DB) + suffix))


def reset_schema_flag() -> None:
    """Allow tests or DB path overrides to re-verify schema cleanly."""
    global _SCHEMA_READY
    _SCHEMA_READY = False


def get_kv(key: str, default=None):
    try:
        with db() as c:
            row = c.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
            return row[0] if row else default
    except Exception:
        return default


def set_kv(key: str, value: str) -> None:
    try:
        with db() as c:
            c.execute(
                "INSERT INTO kv VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)),
            )
    except Exception:
        pass


DEFAULT_SETTINGS = {
    "telemetry_interval_sec": TELEMETRY_INTERVAL,
    "retention_days": DEFAULT_RETENTION_DAYS,
    "temp_warn_c": 80.0,
    "temp_crit_c": 92.0,
    "temp_hysteresis_c": 4.0,
    "ram_warn_pct": 85.0,
    "ram_crit_pct": 94.0,
    "disk_warn_pct": 85.0,
    "disk_crit_pct": 94.0,
    "battery_low_pct": 20.0,
    "battery_wear_warn_pct": 30.0,
    "desktop_notifications": True,
    "notification_sound": False,
    "notify_cooldown_sec": 300,
    "quiet_hours_enabled": False,
    "quiet_start": "22:00",
    "quiet_end": "07:00",
    "cat_hardware": True,
    "cat_software": True,
    "cat_security": True,
    "cat_system": True,
    "cat_screentime": True,
    "daily_screen_limit_min": 0,       # 0 = disabled
    "continuous_session_min": 90,       # 0 = disabled
    "app_limits_json": "{}",            # {"firefox": 120, ...} in minutes/day
    "allow_lan_scan": False,
    "allow_internet_checks": False,   # privacy by default: no DNS lookup / ping to the internet unless the user opts in
}


def get_settings() -> dict:
    raw = get_kv("settings_json")
    defaults = dict(DEFAULT_SETTINGS)
    if raw:
        try:
            parsed = json.loads(raw)
            defaults.update(parsed)
        except Exception:
            pass
    return defaults


def save_settings(settings: dict) -> None:
    merged = get_settings()
    merged.update(settings)
    set_kv("settings_json", json.dumps(merged))


def _run(cmd: list[str], timeout: int = 3) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              env={**os.environ, "LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"}).stdout.strip()
    except Exception:
        return ""


def notify_desktop(title: str, body: str, urgency: str = "normal", cooldown_sec: int | None = None) -> bool:
    settings = get_settings()
    if not settings.get("desktop_notifications", True):
        return False
    cd = int(cooldown_sec if cooldown_sec is not None else settings.get("notify_cooldown_sec", 300))
    last_ts = float(get_kv(f"last_notify:{title}", "0") or 0)
    if time.time() - last_ts < cd:
        return False
    set_kv(f"last_notify:{title}", str(time.time()))
    sent = False
    prefix: list[str] = []
    if os.geteuid() == 0 and TARGET_UID > 0 and USER_NAME and shutil.which("runuser"):
        env_args = []
        rt = os.environ.get("SYSINSIGHT_RUNTIME_DIR") or f"/run/user/{TARGET_UID}"
        dbus = os.environ.get("DBUS_SESSION_BUS_ADDRESS") or (f"unix:path={rt}/bus" if os.path.exists(f"{rt}/bus") else "")
        if dbus:
            env_args.append(f"DBUS_SESSION_BUS_ADDRESS={dbus}")
        if os.environ.get("DISPLAY"):
            env_args.append(f"DISPLAY={os.environ['DISPLAY']}")
        prefix = ["runuser", "-u", USER_NAME, "--"] + (["env", *env_args] if env_args else [])
    if shutil.which("notify-send"):
        try:
            subprocess.Popen(
                prefix + ["notify-send", "-u", urgency, "-a", "SysInsight Extreme", title, body],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            sent = True
        except Exception:
            pass
    if settings.get("notification_sound", False) and shutil.which("paplay"):
        snd = "/usr/share/sounds/freedesktop/stereo/message-new-instant.oga"
        if os.path.exists(snd):
            try:
                subprocess.Popen(prefix + ["paplay", snd], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
    return sent


def idle_seconds() -> float | None:
    if shutil.which("gdbus"):
        out = _run([
            "gdbus", "call", "--session", "--dest", "org.gnome.Mutter.IdleMonitor",
            "--object-path", "/org/gnome/Mutter/IdleMonitor/Core",
            "--method", "org.gnome.Mutter.IdleMonitor.GetIdletime",
        ])
        m = re.search(r"(\d+)", out)
        if m:
            return int(m.group(1)) / 1000.0
    if shutil.which("xprintidle"):
        out = _run(["xprintidle"])
        if out.isdigit():
            return int(out) / 1000.0
    return None


def foreground_app() -> tuple[str | None, str]:
    """Return (app_name, platform_note) for focused window."""
    session = os.environ.get("XDG_SESSION_TYPE", "").lower()
    if session != "wayland" and shutil.which("xdotool") and psutil is not None:
        pid = _run(["xdotool", "getactivewindow", "getwindowpid"])
        if pid.isdigit():
            try:
                return psutil.Process(int(pid)).name(), "x11"
            except Exception:
                pass
    if shutil.which("xdotool") and psutil is not None:
        pid = _run(["xdotool", "getactivewindow", "getwindowpid"])
        if pid.isdigit():
            try:
                return psutil.Process(int(pid)).name(), "xwayland"
            except Exception:
                pass
    if session == "wayland" and shutil.which("gdbus"):
        out = _run([
            "gdbus", "call", "--session", "--dest", "org.gnome.Shell",
            "--object-path", "/org/gnome/Shell",
            "--method", "org.gnome.Shell.Eval",
            "global.display.focus_window ? global.display.focus_window.get_wm_class() : ''",
        ], timeout=2)
        m = re.search(r"\(true,\s*'([^']+)'\)", out)
        if m and m.group(1):
            return m.group(1), "wayland-gnome"
    return None, session or "unknown"


# ---------------------------------------------------------------------------
# Recording helpers
# ---------------------------------------------------------------------------
def record_telemetry_sample(sample: dict, sensors_list: list[dict] | None = None) -> None:
    ts = float(sample.get("ts") or time.time())
    try:
        with db() as c:
            c.execute(
                "INSERT OR REPLACE INTO telemetry_samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    ts,
                    sample.get("cpu"),
                    sample.get("gpu_util"),
                    sample.get("mem_pct"),
                    sample.get("swap_pct"),
                    sample.get("max_temp"),
                    sample.get("max_fan_rpm"),
                    sample.get("battery_pct"),
                    sample.get("disk_r"),
                    sample.get("disk_w"),
                    sample.get("down"),
                    sample.get("up"),
                    sample.get("load_1m"),
                    1 if sample.get("throttled") else 0,
                    sample.get("health_score"),
                    sample.get("perf_score"),
                ),
            )
            if sensors_list:
                rows = [
                    (ts, f"{s['chip']}:{s['label']}", float(s["current"]))
                    for s in sensors_list
                    if s.get("current") is not None
                ]
                if rows:
                    c.executemany("INSERT OR REPLACE INTO sensor_history VALUES(?,?,?)", rows)
    except Exception:
        pass


def save_stress(kind: str, seconds: int, result: dict) -> None:
    import json as _json
    try:
        res = {k: v for k, v in result.items() if k != "series"} | {"series": result.get("series", [])}
        with db() as c:
            c.execute("INSERT OR REPLACE INTO stress_runs VALUES(?,?,?,?)",
                      (time.time(), kind, int(seconds), _json.dumps(res, default=str)))
    except Exception:
        pass


def stress_history(limit: int = 30) -> list[dict]:
    import json as _json
    out = []
    try:
        with db() as c:
            for ts, kind, secs, js in c.execute(
                    "SELECT ts, kind, seconds, result_json FROM stress_runs ORDER BY ts DESC LIMIT ?", (limit,)):
                r = _json.loads(js)
                r.update(ts=ts, kind=kind, seconds=secs)
                out.append(r)
    except Exception:
        pass
    return out


def record_health_snapshot(report: dict) -> None:
    ts = time.time()
    comp_map = {k: v.get("score") for k, v in report.get("components", {}).items()}
    findings = [f.get("title") for f in report.get("findings", []) if f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM")]
    try:
        with db() as c:
            c.execute(
                "INSERT OR REPLACE INTO health_history VALUES(?,?,?,?,?,?)",
                (
                    ts,
                    report.get("overall_health"),
                    report.get("overall_performance"),
                    report.get("confidence_label"),
                    json.dumps(comp_map),
                    json.dumps(findings),
                ),
            )
    except Exception:
        pass


def record_benchmark(component: str, score: float, unit: str, details: dict) -> None:
    try:
        with db() as c:
            c.execute(
                "INSERT OR REPLACE INTO benchmark_history VALUES(?,?,?,?,?)",
                (time.time(), component, float(score), unit, json.dumps(details)),
            )
    except Exception:
        pass


def record_alert(
    severity: str,
    category: str,
    title: str,
    detail: str,
    rule_key: str = "",
    resolved: int = 0,
) -> int | None:
    try:
        with db() as c:
            cur = c.execute(
                "INSERT INTO alerts(ts, severity, category, title, detail, rule_key, acknowledged, resolved) "
                "VALUES(?,?,?,?,?,?,0,?)",
                (time.time(), severity, category, title, detail, rule_key, int(resolved)),
            )
            return cur.lastrowid
    except Exception:
        return None


def acknowledge_alert(alert_id: int | None = None) -> int:
    """Acknowledge a specific alert or all unacknowledged alerts."""
    try:
        with db() as c:
            now = time.time()
            if alert_id is None:
                cur = c.execute("UPDATE alerts SET acknowledged=1, ack_ts=? WHERE acknowledged=0", (now,))
            else:
                cur = c.execute("UPDATE alerts SET acknowledged=1, ack_ts=? WHERE id=?", (now, int(alert_id)))
            return cur.rowcount or 0
    except Exception:
        return 0


def record_system_event(kind: str, summary_txt: str, meta: dict | None = None) -> None:
    try:
        with db() as c:
            c.execute(
                "INSERT INTO system_events(ts, kind, summary, meta_json) VALUES(?,?,?,?)",
                (time.time(), kind, summary_txt, json.dumps(meta or {})),
            )
    except Exception:
        pass


def query_system_events(limit: int = 80) -> list[dict]:
    try:
        with db() as c:
            rows = c.execute(
                "SELECT id, ts, kind, summary, meta_json FROM system_events ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {"id": r[0], "ts": r[1], "kind": r[2], "summary": r[3], "meta": json.loads(r[4] or "{}")}
            for r in rows
        ]
    except Exception:
        return []


def record_devices_seen(devices: list[dict]) -> list[dict]:
    """Upsert USB/LAN devices and return newly discovered ones for Smart Notify."""
    now = time.time()
    newly_seen = []
    try:
        with db() as c:
            for d in devices:
                key = d.get("key")
                if not key:
                    continue
                exists = c.execute("SELECT 1 FROM device_history WHERE device_key=?", (key,)).fetchone()
                if not exists:
                    newly_seen.append(d)
                c.execute(
                    "INSERT INTO device_history VALUES(?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(device_key) DO UPDATE SET "
                    "name=excluded.name, vendor=excluded.vendor, "
                    "last_seen=excluded.last_seen, seen_count=device_history.seen_count+1, "
                    "last_meta_json=excluded.last_meta_json",
                    (
                        key,
                        d.get("kind", "device"),
                        d.get("name", ""),
                        d.get("vendor", ""),
                        d.get("identifier", ""),
                        now,
                        now,
                        1,
                        json.dumps(d.get("meta", {})),
                    ),
                )
    except Exception:
        pass
    return newly_seen


def get_device_history(kind: str | None = None, limit: int = 100) -> list[dict]:
    try:
        with db() as c:
            if kind:
                rows = c.execute(
                    "SELECT device_key, kind, name, vendor, identifier, first_seen, last_seen, seen_count, last_meta_json "
                    "FROM device_history WHERE kind=? ORDER BY last_seen DESC LIMIT ?",
                    (kind, limit),
                ).fetchall()
            else:
                rows = c.execute(
                    "SELECT device_key, kind, name, vendor, identifier, first_seen, last_seen, seen_count, last_meta_json "
                    "FROM device_history ORDER BY last_seen DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out = []
        for r in rows:
            try:
                meta = json.loads(r[8] or "{}")
            except Exception:
                meta = {}
            out.append({
                "key": r[0], "kind": r[1], "name": r[2], "vendor": r[3],
                "identifier": r[4], "first_seen": r[5], "last_seen": r[6],
                "seen_count": r[7], "meta": meta,
            })
        return out
    except Exception:
        return []


def prune_history(retention_days: int | None = None) -> int:
    days = retention_days or int(get_settings().get("retention_days", DEFAULT_RETENTION_DAYS))
    cutoff = time.time() - days * 86400
    deleted = 0
    try:
        with db() as c:
            for tbl in ("telemetry_samples", "sensor_history", "health_history", "alerts", "system_events"):
                cur = c.execute(f"DELETE FROM {tbl} WHERE ts < ?", (cutoff,))
                deleted += cur.rowcount or 0
    except Exception:
        pass
    return deleted


# ---------------------------------------------------------------------------
# Query helpers (1h / 6h / 24h / 7d / 30d / All)
# ---------------------------------------------------------------------------
def query_telemetry_window(hours: float = 1.0) -> dict:
    since = time.time() - hours * 3600 if hours > 0 else 0.0
    cols = [
        "ts", "cpu_pct", "gpu_pct", "mem_pct", "swap_pct", "max_temp_c",
        "fan_rpm", "battery_pct", "disk_r_bps", "disk_w_bps",
        "net_down_bps", "net_up_bps", "load_1m", "throttled", "health_score", "perf_score",
    ]
    rows = []
    stats = {}
    try:
        with db() as c:
            raw = c.execute(
                f"SELECT {','.join(cols)} FROM telemetry_samples WHERE ts>=? ORDER BY ts ASC",
                (since,),
            ).fetchall()
            if len(raw) > 400:
                step = max(1, len(raw) // 400)
                raw = raw[::step]
            for r in raw:
                rows.append(dict(zip(cols, r)))

            for metric in ("cpu_pct", "gpu_pct", "mem_pct", "max_temp_c", "fan_rpm", "battery_pct", "net_down_bps", "net_up_bps", "health_score", "perf_score"):
                agg = c.execute(
                    f"SELECT MIN({metric}), AVG({metric}), MAX({metric}) "
                    f"FROM telemetry_samples WHERE ts>=? AND {metric} IS NOT NULL",
                    (since,),
                ).fetchone()
                stats[metric] = {
                    "min": round(agg[0], 2) if agg and agg[0] is not None else None,
                    "avg": round(agg[1], 2) if agg and agg[1] is not None else None,
                    "max": round(agg[2], 2) if agg and agg[2] is not None else None,
                }
            throttle_count = c.execute(
                "SELECT COUNT(*) FROM telemetry_samples WHERE ts>=? AND throttled=1",
                (since,),
            ).fetchone()
            stats["throttle_events"] = throttle_count[0] if throttle_count else 0
    except Exception:
        pass
    return {"samples": rows, "stats": stats, "hours": hours}


def query_sensor_stats(hours: float = 24.0) -> dict[str, dict]:
    since = time.time() - hours * 3600
    out: dict[str, dict] = {}
    try:
        with db() as c:
            for key, mn, av, mx, cnt in c.execute(
                "SELECT sensor_key, MIN(value), AVG(value), MAX(value), COUNT(*) "
                "FROM sensor_history WHERE ts>=? GROUP BY sensor_key",
                (since,),
            ):
                out[key] = {
                    "min": round(mn, 1),
                    "avg": round(av, 1),
                    "max": round(mx, 1),
                    "samples": cnt,
                }
    except Exception:
        pass
    return out


def query_health_trend() -> dict:
    now = time.time()
    out = {
        "current": None, "previous": None, "h24": [], "d7": [], "d30": [], "all": [],
        "newly_detected": [], "resolved": [], "persistent": [],
    }
    try:
        with db() as c:
            latest = c.execute(
                "SELECT ts, overall_health, overall_perf, confidence, components_json, findings_json "
                "FROM health_history ORDER BY ts DESC LIMIT 2"
            ).fetchall()
            if latest:
                out["current"] = {
                    "ts": latest[0][0],
                    "overall_health": latest[0][1],
                    "overall_perf": latest[0][2],
                    "confidence": latest[0][3],
                    "components": json.loads(latest[0][4] or "{}"),
                    "findings": json.loads(latest[0][5] or "[]"),
                }
            if len(latest) > 1:
                out["previous"] = {
                    "ts": latest[1][0],
                    "overall_health": latest[1][1],
                    "overall_perf": latest[1][2],
                    "components": json.loads(latest[1][4] or "{}"),
                    "findings": json.loads(latest[1][5] or "[]"),
                }
                cur_f = set(out["current"]["findings"])
                prev_f = set(out["previous"]["findings"])
                out["newly_detected"] = sorted(cur_f - prev_f)
                out["resolved"] = sorted(prev_f - cur_f)
                out["persistent"] = sorted(cur_f & prev_f)

            for key, since in (("h24", now - 24 * 3600), ("d7", now - 7 * 86400), ("d30", now - 30 * 86400), ("all", 0.0)):
                rows = c.execute(
                    "SELECT ts, overall_health, overall_perf FROM health_history WHERE ts>=? ORDER BY ts ASC",
                    (since,),
                ).fetchall()
                out[key] = [{"ts": r[0], "health": r[1], "perf": r[2]} for r in rows]
    except Exception:
        pass
    return out


def query_health_history_list(limit: int = 30) -> list[dict]:
    try:
        with db() as c:
            rows = c.execute(
                "SELECT ts, overall_health, overall_perf, confidence, components_json, findings_json "
                "FROM health_history ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "ts": r[0], "overall_health": r[1], "overall_perf": r[2], "confidence": r[3],
                "components": json.loads(r[4] or "{}"), "findings": json.loads(r[5] or "[]"),
            }
            for r in rows
        ]
    except Exception:
        return []


def query_alerts(limit: int = 120, include_ack: bool = True) -> list[dict]:
    try:
        with db() as c:
            where = "" if include_ack else "WHERE acknowledged=0"
            rows = c.execute(
                f"SELECT id, ts, severity, category, title, detail, rule_key, acknowledged, resolved "
                f"FROM alerts {where} ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r[0], "ts": r[1], "severity": r[2], "category": r[3],
                "title": r[4], "detail": r[5], "rule_key": r[6] or "",
                "acknowledged": bool(r[7]), "resolved": bool(r[8]),
            }
            for r in rows
        ]
    except Exception:
        return []


def query_benchmarks(limit: int = 50) -> list[dict]:
    try:
        with db() as c:
            rows = c.execute(
                "SELECT ts, component, score, unit, details_json FROM benchmark_history ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "ts": r[0], "component": r[1], "score": r[2], "unit": r[3],
                "details": json.loads(r[4] or "{}"),
            }
            for r in rows
        ]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Background Daemon (App Usage + 30s Telemetry + Smart Notify)
# ---------------------------------------------------------------------------
class Tracker:
    def __init__(self):
        self.gui_cache: dict[int, str | None] = {}
        self.stop = threading.Event()
        self.me = os.getuid()
        self.last_telemetry = 0.0
        self.last_prune = 0.0
        self.prev_net = None
        self.prev_disk = None
        self.prev_t = time.time()
        self.session_active_sec = 0.0
        self.last_active_ts = time.time()

    def gui_apps(self) -> set[str]:
        if psutil is None:
            return set()
        names = set()
        alive = set()
        for p in psutil.process_iter(["pid", "name", "uids"]):
            try:
                pid = p.info["pid"]
                alive.add(pid)
                if p.info["uids"] is None or p.info["uids"].real != self.me:
                    continue
                if pid not in self.gui_cache:
                    try:
                        env = p.environ()
                        is_gui = bool(env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"))
                    except Exception:
                        is_gui = False
                    nm = p.info["name"] or ""
                    if nm.lower().startswith(IGNORE_PREFIX) or not nm:
                        is_gui = False
                    self.gui_cache[pid] = nm if is_gui else None
                if self.gui_cache[pid]:
                    names.add(self.gui_cache[pid])
            except Exception:
                continue
        for pid in list(self.gui_cache):
            if pid not in alive:
                del self.gui_cache[pid]
        return names

    def tick_usage(self, dt: int = USAGE_INTERVAL) -> None:
        day = date.today().isoformat()
        idle = idle_seconds()
        active = idle is None or idle < IDLE_LIMIT
        rows = []
        if active:
            self.session_active_sec += dt
            self.last_active_ts = time.time()
            rows.append((day, "screen", "screen", dt))
            fg, _ = foreground_app()
            if fg:
                rows.append((day, "focus", fg, dt))
        else:
            rows.append((day, "idle", "idle", dt))
            # Reset continuous active session streak after idle gap
            if idle is not None and idle >= IDLE_LIMIT:
                self.session_active_sec = 0.0
        for n in self.gui_apps():
            rows.append((day, "run", n, dt))
        if rows:
            with db() as c:
                c.executemany(
                    "INSERT INTO usage VALUES(?,?,?,?) ON CONFLICT(day,kind,name) "
                    "DO UPDATE SET seconds=seconds+excluded.seconds",
                    rows,
                )

    def tick_telemetry(self) -> None:
        import collectors as C
        import smart_notify as SN

        now = time.time()
        settings = get_settings()
        interval = max(10, int(settings.get("telemetry_interval_sec", TELEMETRY_INTERVAL)))
        if now - self.last_telemetry < interval:
            return
        self.last_telemetry = now

        cpu = psutil.cpu_percent() if psutil else 0.0
        vm = psutil.virtual_memory() if psutil else None
        sw = psutil.swap_memory() if psutil else None
        temps, fans = C.sensors()
        bats = C.battery()
        gpus = C.gpu_live(wake_sleeping=False)
        throttled = C.thermal_throttle_status().get("any_throttled", False)
        disks = C.disks()

        down = up = disk_r = disk_w = 0.0
        if psutil:
            dt = max(now - self.prev_t, 0.5)
            net_now = psutil.net_io_counters()
            disk_now = psutil.disk_io_counters()
            if self.prev_net and net_now:
                down = max(0.0, (net_now.bytes_recv - self.prev_net.bytes_recv) / dt)
                up = max(0.0, (net_now.bytes_sent - self.prev_net.bytes_sent) / dt)
            if self.prev_disk and disk_now:
                disk_r = max(0.0, (disk_now.read_bytes - self.prev_disk.read_bytes) / dt)
                disk_w = max(0.0, (disk_now.write_bytes - self.prev_disk.write_bytes) / dt)
            self.prev_net, self.prev_disk, self.prev_t = net_now, disk_now, now

        max_temp = max([t["current"] for t in temps] + [g["temp"] for g in gpus if g.get("temp")], default=None)
        max_fan = max([f["rpm"] for f in fans], default=None)
        bat_pct = bats[0]["capacity"] if bats else None
        gpu_util = next((g["util"] for g in gpus if g.get("util") is not None), None)
        load_1m = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0

        sample = {
            "ts": now,
            "cpu": cpu,
            "gpu_util": gpu_util,
            "mem_pct": vm.percent if vm else None,
            "swap_pct": sw.percent if sw else None,
            "max_temp": max_temp,
            "max_fan_rpm": max_fan,
            "battery_pct": bat_pct,
            "disk_r": disk_r,
            "disk_w": disk_w,
            "down": down,
            "up": up,
            "load_1m": load_1m,
            "throttled": throttled,
        }
        record_telemetry_sample(sample, temps)

        # Smart Notify evaluation (deduplicated, hysteresis, quiet hours, recovery)
        SN.evaluate_telemetry_alerts(
            sample=sample,
            fans=fans,
            bats=bats,
            disks=disks,
            continuous_session_sec=self.session_active_sec,
            usage_summary=summary(),
        )

        # Periodic retention cleanup once per hour
        if now - self.last_prune > 3600:
            self.last_prune = now
            prune_history()

    def loop(self) -> None:
        if self.stop.wait(1.2):
            return
        while not self.stop.is_set():
            try:
                self.tick_usage()
                self.tick_telemetry()
            except Exception as exc:
                print("tracker error:", exc)
            self.stop.wait(USAGE_INTERVAL)


def acquire_lock():
    _ensure_data_dir()
    fh = open(LOCK, "w")
    ensure_user_owned(LOCK)
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


_embedded = {"lock": None, "tracker": None}


def start_embedded() -> bool:
    lock = acquire_lock()
    if lock is None:
        return False
    t = Tracker()
    _embedded.update(lock=lock, tracker=t)
    threading.Thread(target=t.loop, daemon=True).start()
    return True


def is_running_elsewhere() -> bool:
    fh = acquire_lock()
    if fh is None:
        return True
    fcntl.flock(fh, fcntl.LOCK_UN)
    fh.close()
    return False


def run_forever() -> None:
    lock = acquire_lock()
    if lock is None:
        print("Tracker already running.")
        return
    Tracker().loop()


def summary() -> dict:
    today = date.today()
    days = [(today - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
    month_start = (today - timedelta(days=29)).isoformat()
    out = {
        "days": days,
        "screen": {d: 0.0 for d in days},
        "idle": {d: 0.0 for d in days},
        "focus_today": [],
        "focus_week": [],
        "focus_month": [],
        "run_today": [],
        "run_week": [],
        "run_month": [],
    }
    try:
        with db() as c:
            for d, s in c.execute("SELECT day, seconds FROM usage WHERE kind='screen' AND day>=?", (days[0],)):
                out["screen"][d] = s
            for d, s in c.execute("SELECT day, seconds FROM usage WHERE kind='idle' AND day>=?", (days[0],)):
                out["idle"][d] = s

            def top(kind, since):
                return c.execute(
                    "SELECT name, SUM(seconds) FROM usage WHERE kind=? AND day>=? "
                    "GROUP BY name ORDER BY 2 DESC LIMIT 25",
                    (kind, since),
                ).fetchall()

            t = today.isoformat()
            out["focus_today"] = top("focus", t)
            out["focus_week"] = top("focus", days[0])
            out["focus_month"] = top("focus", month_start)
            out["run_today"] = top("run", t)
            out["run_week"] = top("run", days[0])
            out["run_month"] = top("run", month_start)
    except Exception as exc:
        out["error"] = str(exc)
    return out


# ----------------------------------------------------------------------------- opt-in background history logger
_BG_NAME = "sysinsight-tracker.desktop"


def _autostart_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    base_p = Path(base) if base else USER_HOME / ".config"
    return base_p / "autostart" / _BG_NAME


def _tracker_command() -> list[str]:
    return [sys.executable or "/usr/bin/python3", str(Path(__file__).resolve().with_name("main.py")), "--tracker"]


def _tracker_procs():
    out = []
    if psutil is None:
        return out
    me = os.getuid()
    for p in psutil.process_iter(["pid", "uids", "cmdline"]):
        try:
            cmd = p.info.get("cmdline") or []
            if "--tracker" in cmd and any(str(c).endswith("main.py") for c in cmd) and p.info["uids"].real == me:
                out.append(p)
        except Exception:
            continue
    return out


def background_logging_enabled() -> bool:
    return _autostart_file().exists()


def set_background_logging(on: bool, start_now: bool = True) -> str:
    """Opt-in login autostart of the history logger. Off by default; nothing runs at startup unless enabled here."""
    f = _autostart_file()
    if on:
        f.parent.mkdir(parents=True, exist_ok=True)
        exec_line = " ".join(shlex.quote(c) for c in _tracker_command())
        f.write_text(
            "[Desktop Entry]\nType=Application\nName=SysInsight Extreme history logger\n"
            "Comment=Records sensor history locally (no network)\n"
            f"Exec={exec_line}\nIcon=utilities-system-monitor\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            encoding="utf-8")
        ensure_user_owned(f.parent)
        ensure_user_owned(f)
        if start_now and not _tracker_procs():
            subprocess.Popen(_tracker_command(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        return "Background history is ON: it starts at login and records locally."
    try:
        f.unlink()
    except FileNotFoundError:
        pass
    for p in _tracker_procs():
        try:
            p.terminate()
        except Exception:
            pass
    return "Background history is OFF: nothing is started at login."
