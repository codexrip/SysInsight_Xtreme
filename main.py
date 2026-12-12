#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Extreme entry point.

  sysinsight                         Open the PyQt6 diagnostic workstation (unprivileged; root-only reads via the polkit helper)
  sysinsight --root                  (advanced) run everything as root from the installed copy
  sysinsight --version               Print version and exit
  sysinsight --tracker               Run the headless background telemetry & usage tracker
  sysinsight --report [FILE]         Generate a full HTML report and exit
  sysinsight --report --customer     Generate a customer-facing HTML report (optionally masked)
  sysinsight --lan                   Include authorized LAN discovery inside --report
  sysinsight --health                Print explainable 16-component health & performance JSON
  sysinsight --benchmark [MODE]      Run component benchmarks (quick|full|advanced) and print JSON
  sysinsight --diagnostics           Run intelligent diagnostics synthesis and print JSON
  sysinsight --security              Run multi-firewall & security audit and print JSON
  sysinsight --tests                 List available hardware diagnostic tests as JSON
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from version import VERSION  # noqa: E402
def _first_existing(*paths: str) -> str:
    """Local installer layout first-class, distro-package layout (/usr/lib/sysinsight) also supported."""
    return next((p for p in paths if os.path.exists(p)), paths[0])


ROOT_WRAPPER = _first_existing("/usr/lib/sysinsight/sysinsight-root", "/usr/local/libexec/sysinsight-root")
INSTALLED_MAIN = _first_existing("/usr/lib/sysinsight/main.py", "/usr/local/share/sysinsight/main.py")


def _trusted_root_file(path: str) -> bool:
    """True only if path is owned by root and not writable by group/others (and neither is its parent)."""
    try:
        for p in (path, os.path.dirname(path)):
            st = os.stat(p)
            if st.st_uid != 0 or (st.st_mode & 0o022):
                return False
        return True
    except OSError:
        return False


def _maybe_root_mode(args: argparse.Namespace) -> None:
    """Opt-in only (--root). The default GUI is unprivileged; privileged reads go through the helper.

    Refuses to elevate unless this very file is the root-owned installed copy, so user-editable
    code is never executed as root.
    """
    if not args.root or os.geteuid() == 0:
        return
    this_main = os.path.realpath(__file__)
    if this_main != os.path.realpath(INSTALLED_MAIN) or not _trusted_root_file(this_main) \
            or not _trusted_root_file(ROOT_WRAPPER):
        print("[SysInsight] --root is only available from the installed, root-owned copy "
              "(run install.sh first). Continuing unprivileged.", file=sys.stderr)
        return
    if not shutil.which("pkexec"):
        print("[SysInsight] pkexec not found; continuing unprivileged.", file=sys.stderr)
        return
    argv = [a for a in sys.argv[1:] if a != "--root"]
    sys.exit(subprocess.run(["pkexec", ROOT_WRAPPER, *argv]).returncode)


def main():
    ap = argparse.ArgumentParser(
        prog="sysinsight",
        description=f"SysInsight Extreme v{VERSION} — Deep Linux Hardware Intelligence, Diagnostics & Security Suite",
    )
    ap.add_argument("--version", action="store_true", help="print version and exit")
    ap.add_argument("--root", action="store_true", help="(advanced) run the whole app as root via polkit; installed copy only")
    ap.add_argument("--no-elevate", action="store_true", help=argparse.SUPPRESS)  # kept for compatibility
    ap.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--tracker", action="store_true", help="run the background usage & telemetry tracker daemon")
    ap.add_argument("--report", nargs="?", const="", metavar="FILE", help="write a full HTML report and exit")
    ap.add_argument("--customer", action="store_true", help="render --report in customer-facing mode with sensitive field masking")
    ap.add_argument("--lan", action="store_true", help="include an authorized LAN device scan in --report")
    ap.add_argument("--health", action="store_true", help="evaluate explainable PC health & performance and print JSON")
    ap.add_argument(
        "--benchmark", nargs="?", const="quick", choices=["quick", "full", "advanced"],
        help="run component benchmarks (quick, full, or advanced) and print JSON",
    )
    ap.add_argument("--native-bench", nargs="?", const="quick", choices=["quick", "full"],
                    help="native C benchmark engine: CPU, memory bandwidth/latency (JSON; progress on stderr)")
    ap.add_argument("--native-stability", type=float, metavar="SECONDS",
                    help="verifying stability test for N seconds; exit code 2 if any calculation/memory error is found")
    ap.add_argument("--diagnostics", action="store_true", help="run intelligent diagnostics synthesis and print JSON")
    ap.add_argument("--security", action="store_true", help="run multi-firewall & contextual security audit and print JSON")
    ap.add_argument("--tests", action="store_true", help="list registered hardware diagnostic tests as JSON")
    a = ap.parse_args()

    _maybe_root_mode(a)

    if a.version:
        print(f"SysInsight Extreme {VERSION} (running from {os.path.dirname(os.path.abspath(__file__))})")
    elif a.tracker:
        import tracker
        tracker.run_forever()
    elif a.report is not None:
        import report
        mode = "customer" if a.customer else "technical"
        print(report.generate(a.report or None, lan=a.lan, mode=mode, mask_sensitive=a.customer))
    elif a.health:
        import health_engine
        print(json.dumps(health_engine.evaluate_all(allow_prompt=False), indent=2, default=str))
    elif a.benchmark is not None:
        import benchmarks
        print(json.dumps(benchmarks.run_suite(mode=a.benchmark), indent=2, default=str))
    elif a.native_bench is not None or a.native_stability:
        import native_bench
        sys.exit(native_bench.cli(a.native_bench, a.native_stability))
    elif a.diagnostics:
        import diagnostics
        print(json.dumps(diagnostics.run_diagnostics(allow_prompt=False), indent=2, default=str))
    elif a.security:
        import security_audit
        print(json.dumps(security_audit.run_security_audit(allow_prompt=False), indent=2, default=str))
    elif a.tests:
        import diagnostic_tests
        print(json.dumps(diagnostic_tests.list_tests(), indent=2, default=str))
    else:
        import ui
        ui.main()


if __name__ == "__main__":
    main()
