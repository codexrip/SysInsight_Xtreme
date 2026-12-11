#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Extreme v0.2.0 privileged read-only diagnostic helper.

Installed root-owned (0755 root:root) at /usr/local/libexec/sysinsight-helper
and invoked via `pkexec` strictly for allowlisted, read-only system commands.
Never accepts arbitrary shell strings or performs destructive operations.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess

DEVICE_RE = re.compile(r"^/dev/(sd[a-z]{1,2}|nvme\d+n\d+|hd[a-z]|vd[a-z]|mmcblk\d+)$")
ALLOWED_ACTIONS = {
    "dmidecode_memory",
    "dmidecode_system",
    "smartctl_info",
    "nvme_smart",
    "nvme_error_log",
    "ss_ports",
    "ufw_status",
    "nft_ruleset",
    "iptables_rules",
    "journal_kernel",
    "journal_auth",
    "sensors_json",
    "perf_stat_cache",
}


def _run(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    exe = shutil.which(cmd[0])
    if not exe:
        return 127, "", f"{cmd[0]} not installed"
    try:
        proc = subprocess.run(
            [exe] + cmd[1:],
            capture_output=True,
            text=True,
            timeout=timeout,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "command timed out"
    except Exception as exc:
        return 1, "", str(exc)


def execute_action(action: str, device: str | None = None) -> dict:
    if action not in ALLOWED_ACTIONS:
        return {"ok": False, "error": f"Unsupported action: {action}"}

    if action == "dmidecode_memory":
        rc, out, err = _run(["dmidecode", "-t", "memory"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "dmidecode_system":
        rc, out, err = _run(["dmidecode", "-t", "system", "-t", "baseboard", "-t", "bios"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "smartctl_info":
        if not device or not DEVICE_RE.match(device):
            return {"ok": False, "error": "Invalid block device path"}
        rc, out, err = _run(["smartctl", "-a", "-j", device], timeout=15)
        if rc == 127:
            return {"ok": False, "error": err}
        # smartctl uses bitmask exit codes; JSON output is still valid on warning bits
        return {"ok": bool(out.strip()), "stdout": out, "stderr": err, "rc": rc}

    if action == "nvme_smart":
        if not device or not DEVICE_RE.match(device):
            return {"ok": False, "error": "Invalid NVMe device path"}
        rc, out, err = _run(["nvme", "smart-log", "-o", "json", device], timeout=10)
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "nvme_error_log":
        if not device or not DEVICE_RE.match(device):
            return {"ok": False, "error": "Invalid NVMe device path"}
        rc, out, err = _run(["nvme", "error-log", "-o", "json", device], timeout=10)
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "ss_ports":
        rc, out, err = _run(["ss", "-tulnpH"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "ufw_status":
        rc, out, err = _run(["ufw", "status", "verbose"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "nft_ruleset":
        rc, out, err = _run(["nft", "-j", "list", "ruleset"])
        if rc != 0 and rc != 127:
            rc, out, err = _run(["nft", "list", "ruleset"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "iptables_rules":
        rc, out, err = _run(["iptables", "-S"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "journal_kernel":
        rc, out, err = _run(["journalctl", "-k", "-p", "err", "-b", "-n", "60", "--no-pager"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "journal_auth":
        rc, out, err = _run(["journalctl", "-u", "ssh", "-u", "sshd", "-n", "40", "--no-pager"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "sensors_json":
        rc, out, err = _run(["sensors", "-j"])
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    if action == "perf_stat_cache":
        rc, out, err = _run(
            ["perf", "stat", "-x,", "-e", "cache-references,cache-misses,L1-dcache-loads,L1-dcache-load-misses,LLC-loads,LLC-load-misses", "-a", "--", "sleep", "0.25"],
            timeout=6,
        )
        # perf stat writes CSV metrics to stderr
        return {"ok": rc == 0, "stdout": out, "stderr": err}

    return {"ok": False, "error": "Unhandled action"}


# ---------------------------------------------------------------------------
# Client-side helper wrapper used by the unprivileged GUI / collectors
# ---------------------------------------------------------------------------
INSTALLED_HELPER = next((q for q in ("/usr/lib/sysinsight/sysinsight-helper", "/usr/local/libexec/sysinsight-helper")
                         if os.path.exists(q)), "/usr/local/libexec/sysinsight-helper")
_CACHE: dict[tuple[str, str], tuple[float, dict]] = {}


def run_privileged(action: str, device: str = "", ttl: float = 120.0, allow_prompt: bool = False) -> dict:
    """Run a read-only privileged action via cached direct root or pkexec."""
    import time

    key = (action, device)
    now = time.time()
    if key in _CACHE and (now - _CACHE[key][0]) < ttl:
        return _CACHE[key][1]

    # If already root, execute directly without pkexec
    if os.geteuid() == 0:
        res = execute_action(action, device or None)
        _CACHE[key] = (now, res)
        return res

    if not allow_prompt:
        return {"ok": False, "error": "Root authorization required (click 'Unlock Privileged Diagnostics')"}

    res = _pkexec_call(["--action", action] + (["--device", device] if device else []))
    if res.get("ok") or "error" not in res:
        _CACHE[key] = (now, res)
    return res


def _helper_trusted() -> bool:
    try:
        for q in (INSTALLED_HELPER, os.path.dirname(INSTALLED_HELPER)):
            st = os.stat(q)
            if st.st_uid != 0 or (st.st_mode & 0o022):
                return False
        return True
    except OSError:
        return False


def _pkexec_call(extra: list[str]) -> dict:
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return {"ok": False, "error": "pkexec is not installed"}
    if not _helper_trusted():
        return {"ok": False, "error": "Root helper is not installed (run install.sh); refusing to run an unverified script as root"}
    try:
        proc = subprocess.run([pkexec, INSTALLED_HELPER, *extra], capture_output=True, text=True, timeout=60)
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
        return {"ok": False, "error": proc.stderr.strip() or f"pkexec exited with {proc.returncode}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


BUNDLE_ACTIONS = ("dmidecode_memory", "dmidecode_system", "ss_ports", "ufw_status", "nft_ruleset",
                  "iptables_rules", "journal_kernel", "journal_auth", "sensors_json")


def unlock_all(devices: list[str] | None = None, ttl: float = 600.0) -> dict:
    """ONE password prompt: run every read-only action in a single pkexec call and prime the cache."""
    import time
    now = time.time()
    if os.geteuid() == 0:
        out = {a: execute_action(a) for a in BUNDLE_ACTIONS}
        for d in devices or []:
            for a in ("smartctl_info", "nvme_smart", "nvme_error_log"):
                if a != "smartctl_info" and "nvme" not in d:
                    continue
                out[f"{a}|{d}"] = execute_action(a, d)
    else:
        args = ["--bundle"] + [x for d in (devices or []) for x in ("--device", d)]
        r = _pkexec_call(args)
        if "results" not in r:
            return r
        out = r["results"]
    for k, v in out.items():
        a, _, d = k.partition("|")
        _CACHE[(a, d)] = (now, v)
    return {"ok": True, "count": len(out)}


def clear_cache() -> None:
    _CACHE.clear()


def main() -> None:
    ap = argparse.ArgumentParser(prog="sysinsight-helper")
    ap.add_argument("--action", choices=sorted(ALLOWED_ACTIONS))
    ap.add_argument("--device", action="append", default=[])
    ap.add_argument("--bundle", action="store_true")
    args = ap.parse_args()
    if args.bundle:
        res = {a: execute_action(a) for a in BUNDLE_ACTIONS}
        for d in args.device:
            if DEVICE_RE.match(d):
                for a in (("nvme_smart", "nvme_error_log") if "nvme" in d else ("smartctl_info",)):
                    res[f"{a}|{d}"] = execute_action(a, d)
        print(json.dumps({"ok": True, "results": res}))
        return
    if not args.action:
        ap.error("--action or --bundle required")
    print(json.dumps(execute_action(args.action, (args.device or [""])[0] or None)))


if __name__ == "__main__":
    main()
