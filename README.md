# SysInsight Extreme

Current version: see `version.py`, or run `sysinsight --version`. Install guide: https://codexrip.github.io/SysInsight_Xtreme/guide.html

A Linux hardware-intelligence workstation (HWiNFO + health scoring + stress lab + security audit) for Zorin/Ubuntu/Debian.

## What changed in 0.1.0
**Security model (Phase 1)**
- The GUI now runs **as you**, not as root. Click **Unlock Root Telemetry** once: a single polkit prompt runs one allow-listed,
  read-only helper (`dmidecode`, `smartctl`, `nvme`, firewall, kernel log) and caches the results.
- The helper is only ever executed from `/usr/local/libexec/sysinsight-helper` and only if it is root-owned and not
  group/world-writable. Running from an unpacked folder can never execute your editable code as root.
- `--root` (advanced) still exists but works only from the installed copy. The predictable `/tmp/sysinsight-runtime-0` is gone.

**Fixes (Phase 0)**
- 19 tab labels lost their `&` (Qt mnemonic) — fixed.
- "Performance" now uses smoothed load (CLI and GUI agree) and blends in benchmark-vs-own-best when available.
- "Runs from memfd" is MEDIUM (Docker/Flatpak/runc/browsers use it), no longer HIGH.

**New (Phase 2 + merged Stress/Insights)**
- **Sensor Monitor** — every hwmon sensor, per-core load and clock, RAPL package power, AMD/Intel GPU, battery V/A/W/health,
  RAM/swap, disk and network rates. Current/min/max/avg, 1 s polling (0.5–5 s), graph up to 8 sensors, filter, **CSV recording**.
  A sleeping dGPU is never woken. Sensors needing root (RAPL on new kernels) are reported, not faked.
- **Stress Lab** — CPU / RAM / full-load test with hard safety limits (aborts at your °C limit, refuses with no temperature
  sensor, blocks on low battery, kills every worker on abort/close), cooling score + grade, clock retention, throttle events, history.
- **Insights** — "Why is it slow right now?" (root cause ranked above symptom) and findings from history: idle-temperature
  creep, dead fan, throttling, hot minutes, memory pressure, worn battery.
- Tray icon with live CPU temp / fan / load tooltip. Report gains sensor snapshot, insights and stress history.

**Phase 3 (hardware identification)**
- **System Identity** page: CPU codename / process / launch year (Intel family 6 and AMD families 10h–1Ah tables; unknown models
  say "not in database" instead of guessing), x86-64 level, feature groups, cache topology, kernel-reported CPU mitigations,
  all PCI devices with link speed (flags a GPU/NVMe link running below its maximum), display panels parsed from EDID
  (maker, model, resolution, size, PPI) and RAM checks (running below rated speed, mixed sizes/types).

**Phase 4 (native benchmark engine)**
- `native/sibench.c`: a dependency-free C engine (pthreads) compiled on *your* machine with `-march=native`
  (gcc or clang; falls back to a generic build; every build must pass a self-test: SHA-256 known answer, matrix multiply vs
  reference, determinism). The binary lives in `~/.cache/sysinsight/` and is only ever run as you, never as root.
- **Throughput:** integer ALU, FP64 chains, 4-wide FMA SIMD, matrix multiply, SHA-256 — each on one thread and on all threads
  (with scaling), **memory** read/write/copy bandwidth, and a **latency curve** (16 KB → 256 MB random pointer chase) that
  shows where L1 / L2 / L3 / RAM begin.
- **Verifying stability test:** every thread repeatedly recomputes integer, float and SHA-256 work with known-good answers and
  writes/reads back memory patterns. Any mismatch is a real hardware error (bad RAM, unstable clocks, overheating). Reports
  errors per type, speed change start→end (throttling), peak temperature and clocks. Test hook proven in the test suite:
  injected corruption is detected.
- **Honest scoring:** there is no invented reference database. Results are compared with your own previous runs
  ("vs last run", "vs your best"); the first run becomes your baseline.
- **Safety:** stops at your temperature limit (90/95/98 °C) or on low battery, refuses long loads without a temperature sensor,
  kills the engine on Stop/close.

## How to run it
    bash install.sh                       # installs build-essential, builds the engine for your CPU
    sysinsight                            # GUI -> sidebar "Native Benchmark"
      Run benchmark      -> pick Quick / Full / CPU only / Memory only, press Run benchmark
      Run stability test -> pick a length (30 s … 1 h) and a safety limit, press Run stability test
    sysinsight --native-bench quick       # JSON to stdout, progress on stderr   (or: full)
    sysinsight --native-stability 600     # 10-minute verifying test; exit code 0 = clean, 2 = errors found, 3 = stopped by safety
    # standalone engine, no Python at all:
    gcc -O3 -march=native -pthread -o sibench native/sibench.c -lm
    ./sibench --selftest ; ./sibench --seconds 2 ; ./sibench --stability 60 --threads 4
Tips: plug in the charger and close other apps first; run the same test before and after cleaning fans/repasting, and compare.
A 10–30 minute stability test is the right length to expose heat and RAM problems; 1 h before trusting an overclock.

## Install
    bash install.sh          # apt packages, root-owned helper + polkit policy, launcher, tracker autostart
    sysinsight               # runs as you
    sysinsight --report      # HTML report;  --health / --security / --diagnostics / --benchmark  (JSON)
    python3 sensor_engine.py 5   # sensor engine on its own, no GUI

## Tests
    python3 -m pytest tests -q      # 52 tests: privilege rules, sensor engine on a fake M6800 /sys, stress safety,
                                    # insights rules, and a GUI smoke test that opens all 26 pages and runs the new benchmark

## Honest limits
- Verified on a cloud VM and fake hardware trees only. **Not yet run on a real Precision M6800**: the installer, the polkit
  prompt, real dell_smm/amdgpu values, Wayland and the tray icon need your confirmation.
- No MSR/SMBus/embedded-controller access, no fan control, no DIMM SPD timings (only what dmidecode reports), no benchmark reference database (results are compared with your own history).
- Estimates of "expected life" are heuristics with stated confidence, not guarantees.

## Roadmap
Phase 5 .deb/Flatpak packaging.


## v0.3.0 — Phase 5: packaging and privacy
- `make install PREFIX=/usr DESTDIR=...` (distro-friendly layout) and `sh packaging/build-deb.sh` (reproducible `.deb`, identical bytes on every build).
- Internet checks are now **off by default** (Settings toggle). See `PRIVACY.md` and `SECURITY.md`.
- Customer-mode reports now redact serials/UUIDs, Wi-Fi names, MAC/IP addresses, host and user names.
- Licensed under **GPL-3.0-or-later** (see `LICENSE`). **No warranty**: stress tests push hardware hard; use them on healthy, cooled machines.
- Maintainer contact is currently GitHub only (a real e-mail can be added later).
- Verified only in an Ubuntu 24.04 sandbox: build, install, purge, tests. Not yet verified: real hardware install, other distros, lintian.

## v0.3.1
- Settings: **Record history in the background** (off by default; nothing starts at login unless you turn it on).
- Signed APT repository support: see `packaging/RELEASING.md` and the site's `updates.html`.

## v0.3.2
- Fixed: the window and dashboard showed "v0.2.0". The version now comes from one file (`version.py`).
- `sysinsight --version` also prints which folder it runs from, to spot an old `install.sh` copy shadowing the package.
- The package warns if an old copy is found in `/usr/local`; `install.sh` refuses to run next to the .deb. See `docs/guide.html` for the cleanup commands.

## v0.3.3 (first fixes from a real-hardware report)
- Security scan no longer fails on exposed services; the same service on IPv4 and IPv6 is reported once, with clear advice.
- `zram`/loop devices are no longer listed as physical drives.
- All parsed commands run in the C locale, so non-English systems (e.g. Urdu dates in journalctl) parse correctly.
- Repeated copies of one kernel error count as one problem; idle PCIe link slow-downs no longer reduce the score.
- Benchmark table shows the engine for native results; battery "cycles" shows n/a when the firmware reports none.
