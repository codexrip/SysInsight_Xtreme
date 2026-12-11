# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Python side of the native benchmark engine (native/sibench.c).

* Compiles the C source on first use into the user's cache (never as root, never from a writable
  location the user does not own), with -march=native; falls back to a generic build.
* Runs the engine as a child process, streams its JSON lines, and watches the sensor engine while it runs
  (temperature, clock speed, throttling) so a result always comes with the thermal context.
* Safety: aborts on over-temperature or low battery and always kills the child on stop/close.
* Compares every result with your own history (there is no fake "reference score" database).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import threading
import time

import sensor_engine as SE
import tracker as T

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "native", "sibench.c")


class BenchError(RuntimeError):
    pass


def _cache_dir() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    d = os.path.join(base, "sysinsight")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def _compiler() -> str | None:
    for cc in (os.environ.get("CC"), "gcc", "cc", "clang"):
        if cc and shutil.which(cc):
            return shutil.which(cc)
    return None


def ensure_binary(force: bool = False) -> dict:
    """Return {"path", "flags", "compiler", "built": bool}. Raises BenchError with a helpful message."""
    if not os.path.exists(SOURCE):
        raise BenchError(f"Benchmark source not found at {SOURCE}")
    cc = _compiler()
    with open(SOURCE, "rb") as fh:
        src = fh.read()
    if not cc:
        raise BenchError("No C compiler found. Install one with:  sudo apt install build-essential")
    try:
        ver = subprocess.run([cc, "--version"], capture_output=True, text=True, timeout=10).stdout.splitlines()[0]
    except Exception:
        ver = cc
    key = hashlib.sha256(src + ver.encode()).hexdigest()[:12]
    out = os.path.join(_cache_dir(), f"sibench-{key}")
    meta = out + ".json"
    if not force and os.path.isfile(out) and os.access(out, os.X_OK) and os.stat(out).st_uid == os.getuid():
        try:
            m = json.load(open(meta))
            return {"path": out, "flags": m["flags"], "compiler": m["compiler"], "built": False}
        except Exception:
            pass
    last_err = ""
    for flags in (["-O3", "-march=native"], ["-O3"], ["-O2"]):
        tmp = out + f".tmp{os.getpid()}"
        r = subprocess.run([cc, *flags, "-pthread", "-o", tmp, SOURCE, "-lm"], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            last_err = r.stderr[-400:]
            continue
        st = subprocess.run([tmp, "--selftest"], capture_output=True, text=True, timeout=30)
        try:
            ok = json.loads(st.stdout.strip().splitlines()[-1])
        except Exception:
            ok = {}
        if not (ok.get("sha256") and ok.get("matmul") and ok.get("deterministic")):
            last_err = f"self-test failed with {' '.join(flags)}: {st.stdout[-200:]}"
            os.unlink(tmp)
            continue
        os.chmod(tmp, 0o700)
        os.replace(tmp, out)
        json.dump({"flags": " ".join(flags), "compiler": ver}, open(meta, "w"))
        return {"path": out, "flags": " ".join(flags), "compiler": ver, "built": True}
    raise BenchError("Could not build the benchmark engine: " + last_err)


# ----------------------------------------------------------------------------- history comparison
def _history(prefix: str = "native_") -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for b in T.query_benchmarks(1000):
        if b["component"].startswith(prefix):
            out.setdefault(b["component"], []).append(b)
    return out


def _cmp(hist: dict, comp: str, value: float, higher_better: bool = True) -> dict:
    runs = hist.get(comp, [])
    last = runs[0]["score"] if runs else None
    best = (max if higher_better else min)(r["score"] for r in runs) if runs else None

    def pct(ref):
        if not ref or not value:
            return None
        return round((value / ref - 1.0) * 100.0 if higher_better else (ref / value - 1.0) * 100.0, 1)
    return {"vs_last_pct": pct(last), "vs_best_pct": pct(best), "runs": len(runs)}


def enrich_suite(res: dict, save: bool = True) -> dict:
    """Add history comparison, an own-best index, and persist the numbers."""
    hist = _history()
    ratios = []
    for t in res.get("tests", []):
        for kind in ("single", "multi"):
            comp = f"native_{t['name']}_{kind}"
            t[f"{kind}_cmp"] = _cmp(hist, comp, t[kind])
            if t[f"{kind}_cmp"]["vs_best_pct"] is not None:
                ratios.append(100.0 + t[f"{kind}_cmp"]["vs_best_pct"])
            if save and t[kind] > 0:
                T.record_benchmark(comp, t[kind], t["unit"], {"label": t["label"], "threads": res.get("threads"), "flags": res.get("flags")})
    mem = res.get("memory")
    if mem:
        mem["cmp"] = {}
        for k in ("read", "write", "copy"):
            for kind in ("single", "multi"):
                key, comp = f"{k}_{kind}_gbs", f"native_mem_{k}_{kind}"
                mem["cmp"][key] = _cmp(hist, comp, mem[key])
                if mem["cmp"][key]["vs_best_pct"] is not None:
                    ratios.append(100.0 + mem["cmp"][key]["vs_best_pct"])
                if save and mem[key] > 0:
                    T.record_benchmark(comp, mem[key], "GB/s", {"size_mb": mem["size_mb"]})
    lat = res.get("latency") or []
    if lat:
        res["latency_summary"] = latency_summary(lat)
        dram = res["latency_summary"].get("dram_ns")
        if dram and save:
            T.record_benchmark("native_latency_dram", dram, "ns", {})
        if dram:
            res["latency_summary"]["cmp"] = _cmp(hist, "native_latency_dram", dram, higher_better=False)
    # honest summary: average of this run relative to your own best runs (100 = as good as your best)
    res["index_vs_best"] = round(sum(ratios) / len(ratios), 1) if ratios else None
    res["first_run"] = not ratios
    return res


def latency_summary(lat: list[dict]) -> dict:
    """Pick representative points: L1 (smallest), where latency doubles (cache edges), and DRAM (largest)."""
    pts = [(p["size_kb"], p["ns"]) for p in lat if p.get("ns", -1) > 0]
    if not pts:
        return {}
    out = {"l1_ns": pts[0][1], "dram_ns": pts[-1][1], "dram_size_kb": pts[-1][0], "edges": []}
    for (s0, n0), (s1, n1) in zip(pts, pts[1:]):
        if n1 > n0 * 1.6 and n1 - n0 > 1.5:
            out["edges"].append({"after_kb": s0, "from_ns": n0, "to_ns": n1})
    return out


def stability_verdict(res: dict, max_temp: float | None, throttle_events: float | None) -> dict:
    err = res.get("errors_total", 0)
    a, b = res.get("rate_first") or 0, res.get("rate_last") or 0
    drop = round((1 - b / a) * 100.0, 1) if a > 0 else None
    if err:
        parts = [f"{k}: {v}" for k, v in (res.get("errors") or {}).items() if v]
        return {"grade": "F", "status": "FAILED", "drop_pct": drop,
                "verdict": f"{err} calculation/memory error(s) detected ({', '.join(parts)}). A healthy machine makes zero. "
                           "Likely causes: unstable overclock or XMP profile, failing RAM, overheating, or a failing CPU/power supply. "
                           "Run the Stress Lab RAM test and check temperatures."}
    if drop is not None and drop > 15 and res.get("seconds", 0) >= 20:   # shorter runs are too noisy to call
        return {"grade": "C", "status": "PASSED (throttling)", "drop_pct": drop,
                "verdict": f"No errors, but speed fell {drop:.0f}% during the run. The CPU is slowing itself down (heat or power limits)."
                           + (f" Peak temperature {max_temp:.0f} °C." if max_temp else "")}
    return {"grade": "A", "status": "PASSED", "drop_pct": drop,
            "verdict": f"No errors in {res.get('units', 0):.0f} verified work units over {res.get('seconds', 0):.0f} s"
                       + (f"; speed stayed within {abs(drop):.0f}% of the start." if drop is not None else ".")}


# ----------------------------------------------------------------------------- the run
class NativeRun:
    """kind: "suite" or "stability". Thread-safe state for the GUI to poll, like stress_lab.StressRun."""

    def __init__(self, kind="suite", seconds=1.0, threads=None, mem_mb=None, only=None, stability_s=60,
                 abort_temp=95.0, engine=None, binary=None):
        self.kind, self.seconds, self.threads = kind, float(seconds), threads or (os.cpu_count() or 1)
        self.mem_mb, self.only, self.stability_s, self.abort_temp = mem_mb, only, float(stability_s), float(abort_temp)
        self.engine = engine or SE.shared()
        self.binary = binary
        self.state, self.reason, self.result = "idle", "", None
        self.stage, self.pct = "", 0
        self.samples: list[dict] = []
        self.t0 = 0.0
        self._proc: subprocess.Popen | None = None
        self._th: threading.Thread | None = None
        self._stop = False
        self._events: list[dict] = []
        self._last_rate = None

    # -- control
    def start(self) -> bool:
        try:
            info = self.binary or ensure_binary()
        except BenchError as e:
            self.state, self.reason = "error", str(e)
            return False
        self.info = info
        m = self._metrics()
        if "cpu_temp" not in m and self.kind == "stability":
            self.state, self.reason = "error", "No CPU temperature sensor found — refusing to run a long load without thermal protection."
            return False
        if m.get("batt_discharging") == 1.0 and (m.get("batt_pct") if m.get("batt_pct") is not None else 100) < 25 and self.kind == "stability":
            self.state, self.reason = "error", "Battery is below 25% and not charging — plug in the charger first."
            return False
        cmd = [info["path"], "--threads", str(self.threads), "--seconds", str(self.seconds)]
        if self.mem_mb:
            cmd += ["--mem-mb", str(self.mem_mb)]
        if self.only:
            cmd += ["--only", self.only]
        if self.kind == "stability":
            cmd += ["--stability", str(self.stability_s)]
        self._proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1,
                                      start_new_session=True)
        self.state, self.t0 = "running", time.time()
        self._th = threading.Thread(target=self._run, name="native-bench", daemon=True)
        self._th.start()
        return True

    def stop(self):
        self._stop = True
        self._terminate()

    def join(self, timeout=None):
        if self._th:
            self._th.join(timeout)

    def _terminate(self):
        p = self._proc
        if p and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGTERM)       # engine prints a final result on SIGTERM
            except Exception:
                pass

    def _kill(self):
        p = self._proc
        if p and p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                pass

    # -- internals
    def _metrics(self) -> dict:
        eng = self.engine
        if not (eng._thread and eng._thread.is_alive()):
            eng.poll_once()
        r = eng.metrics()
        m = {k: r[k] for k in ("cpu_temp", "gpu_temp", "cpu_mhz", "throttle", "fan_cpu") if k in r}
        if "battery_pct" in r:
            m["batt_pct"] = r["battery_pct"]
        if "batt_discharging" in r:
            m["batt_discharging"] = r["batt_discharging"]
        return m

    def _sample(self, rate=None):
        m = self._metrics()
        m["ts"] = time.time()
        if rate is not None:
            m["rate"] = rate
        self.samples.append(m)
        return m

    def _watchdog(self):
        """Runs once per second in the reader thread: thermal and battery protection."""
        m = self._sample(self._last_rate)
        t = m.get("cpu_temp")
        if t is not None and t >= self.abort_temp:
            self.reason = f"Stopped: CPU reached {t:.0f} °C (limit {self.abort_temp:.0f} °C)"
            self.state = "aborted"
            self._terminate()
        elif m.get("batt_discharging") == 1.0 and m.get("batt_pct", 100) < 15:
            self.reason = "Stopped: battery below 15% and not charging"
            self.state = "aborted"
            self._terminate()

    def _run(self):
        final = None
        self._sample()
        wd_stop = threading.Event()

        def ticker():
            while not wd_stop.wait(1.0):
                self._watchdog()
        threading.Thread(target=ticker, daemon=True).start()
        try:
            for line in self._proc.stdout:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev.get("event") == "progress":
                    self.stage, self.pct = ev.get("stage", ""), ev.get("pct", self.pct)
                    if "units_per_s" in ev:
                        self._last_rate = ev["units_per_s"]
                elif ev.get("event") == "result":
                    final = ev
        finally:
            wd_stop.set()
            try:
                self._proc.wait(timeout=10)
            except Exception:
                self._kill()
            self._finish(final)

    def _finish(self, final):
        samples = self.samples
        temps = [s["cpu_temp"] for s in samples if "cpu_temp" in s]
        mhz = [s["cpu_mhz"] for s in samples if s.get("cpu_mhz")]
        thr = [s["throttle"] for s in samples if "throttle" in s]
        ctx = {
            "max_temp": max(temps) if temps else None, "avg_temp": sum(temps) / len(temps) if temps else None,
            "clock_start_mhz": mhz[0] if mhz else None, "clock_min_mhz": min(mhz) if mhz else None,
            "clock_avg_mhz": sum(mhz) / len(mhz) if mhz else None,
            "throttle_events": (thr[-1] - thr[0]) if len(thr) >= 2 else None,
        }
        if not final or final.get("error"):
            self.state = "error" if self.state != "aborted" else "aborted"
            self.reason = self.reason or (final or {}).get("error") or "The benchmark engine ended without a result."
            return
        final.update(ctx)
        final["flags"] = self.info["flags"]
        final["compiler"] = self.info["compiler"]
        final["wall_seconds"] = round(time.time() - self.t0, 1)
        if self.kind == "suite":
            enrich_suite(final, save=not final.get("stopped_early") and self.state != "aborted")
        else:
            final.update(stability_verdict(final, ctx["max_temp"], ctx["throttle_events"]))
            if self.state == "aborted":
                final["status"], final["grade"] = "STOPPED (safety)", "-"
            T.save_stress("native_stability", int(final.get("seconds", 0)), {k: v for k, v in final.items() if k != "series"})
        final["series"] = [{"ts": s["ts"], "cpu_temp": s.get("cpu_temp"), "mhz": s.get("cpu_mhz"), "rate": s.get("rate")} for s in samples]
        self.result = final
        if self.state == "running":
            self.state = "done"
            if self._stop:
                final["stopped_early"] = True


def cli(suite: str | None, stability: float | None) -> int:
    """Command-line entry used by `sysinsight --native-bench` and `--native-stability`."""
    import sys
    kind = "stability" if stability else "suite"
    run = NativeRun(kind, seconds=0.5 if suite == "quick" else 2.0, stability_s=stability or 0,
                    mem_mb=None)
    if not run.start():
        print(json.dumps({"error": run.reason}), file=sys.stdout)
        return 1
    try:
        while run.state == "running":
            print(f"[{run.stage or 'starting'}] {run.pct}%", file=sys.stderr, flush=True)
            time.sleep(1.0)
            if run._proc and run._proc.poll() is not None:
                break
        run.join(30)
    except KeyboardInterrupt:
        run.stop(); run.join(30)
    if run.result:
        res = {k: v for k, v in run.result.items() if k != "series"}
        print(json.dumps(res, indent=2, default=str))
        return 2 if res.get("errors_total") else (3 if run.state == "aborted" else 0)
    print(json.dumps({"error": run.reason or "no result"}))
    return 1
