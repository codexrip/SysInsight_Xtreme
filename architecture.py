# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Extreme Low-Level Hardware Architecture & Microarchitecture Engine v0.2.0 (Section 5 & 9).

Strictly separates:
  1. Direct OS/hardware-exposed measurements (sysfs, /proc/cpuinfo, /proc/interrupts, PCIe/SATA/USB sysfs).
  2. Static architectural specifications inferred from CPU family/model/ISA flags.
  3. Optional hardware PMU counter data (perf stat) only when OS permissions allow.
Never fabricates live CPU register values, ALU utilization percentages, or cache hit/miss rates.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess

import collectors as C
import privileged_helper as PH


def _read(path: str, default: str = "") -> str:
    return C.read(path, default)


def _num(path: str, default: float | None = None) -> float | None:
    return C.num(path, default)


# ---------------------------------------------------------------------------
# A. CPU Microarchitecture, Topology, Hybrid Cores, C-States, P-States & Power
# ---------------------------------------------------------------------------
_INTEL_MICROARCH_BY_MODEL = {
    0x3C: "Haswell (4th Gen Core, 22nm) — e.g. Core i7-4xxxMQ (Dell Precision M6800)",
    0x45: "Haswell ULT (22nm)",
    0x46: "Haswell GT3e (Crystal Well, 22nm)",
    0x3D: "Broadwell (5th Gen Core, 14nm)",
    0x4E: "Skylake (6th Gen Core, 14nm)",
    0x5E: "Skylake-S/H (6th Gen Core, 14nm)",
    0x8E: "Kaby Lake / Whiskey Lake / Amber Lake (14nm)",
    0x9E: "Kaby Lake / Coffee Lake (14nm)",
    0xA5: "Comet Lake (10th Gen Core, 14nm)",
    0x8C: "Tiger Lake (11th Gen Core, 10nm SuperFin)",
    0x97: "Alder Lake (12th Gen Core, Intel 7)",
    0x9A: "Alder Lake Mobile (12th Gen Core)",
    0xB7: "Raptor Lake (13th/14th Gen Core)",
    0xAA: "Meteor Lake (Core Ultra Series 1)",
}


def cpu_microarchitecture() -> dict:
    raw = _read("/proc/cpuinfo")
    blocks = [b for b in raw.split("\n\n") if b.strip()]
    first: dict[str, str] = {}
    for line in (blocks[0].splitlines() if blocks else []):
        if ":" in line:
            k, v = line.split(":", 1)
            first[k.strip()] = v.strip()

    vendor = first.get("vendor_id", "Unknown")
    family = int(first["cpu family"]) if first.get("cpu family", "").isdigit() else None
    model = int(first["model"]) if first.get("model", "").isdigit() else None
    stepping = int(first["stepping"]) if first.get("stepping", "").isdigit() else None
    microcode = first.get("microcode", "Unknown")
    flags = set(first.get("flags", "").split())

    generation = "Inferred from family/model"
    if vendor == "GenuineIntel" and family == 6 and model is not None:
        generation = _INTEL_MICROARCH_BY_MODEL.get(model, f"Intel Family 6 Model 0x{model:02X}")
    elif vendor == "AuthenticAMD" and family is not None:
        generation = {0x17: "AMD Zen / Zen+ / Zen 2", 0x19: "AMD Zen 3 / Zen 4", 0x1A: "AMD Zen 5"}.get(
            family, f"AMD Family 0x{family:02X} Model 0x{model or 0:02X}"
        )

    topology = []
    phys_ids = set()
    core_pairs = set()
    hybrid_p = set()
    hybrid_e = set()
    pcore_list = _read("/sys/devices/cpu_core/cpus")
    ecore_list = _read("/sys/devices/cpu_atom/cpus")
    if pcore_list:
        hybrid_p.add(pcore_list)
    if ecore_list:
        hybrid_e.add(ecore_list)

    for cpu_dir in sorted(glob.glob("/sys/devices/system/cpu/cpu[0-9]*"), key=lambda p: int(re.search(r"(\d+)$", p).group(1))):
        cid = int(re.search(r"(\d+)$", cpu_dir).group(1))
        pkg = _read(cpu_dir + "/topology/physical_package_id", "0")
        core = _read(cpu_dir + "/topology/core_id", str(cid))
        sibs = _read(cpu_dir + "/topology/thread_siblings_list", str(cid))
        cur_khz = _num(cpu_dir + "/cpufreq/scaling_cur_freq")
        min_khz = _num(cpu_dir + "/cpufreq/scaling_min_freq")
        max_khz = _num(cpu_dir + "/cpufreq/scaling_max_freq")
        base_khz = _num(cpu_dir + "/cpufreq/base_frequency")
        phys_ids.add(pkg)
        core_pairs.add((pkg, core))
        topology.append({
            "cpu": cid, "socket": pkg, "core_id": core, "siblings": sibs,
            "cur_mhz": round(cur_khz / 1000.0, 0) if cur_khz else None,
            "base_mhz": round(base_khz / 1000.0, 0) if base_khz else None,
            "min_mhz": round(min_khz / 1000.0, 0) if min_khz else None,
            "max_mhz": round(max_khz / 1000.0, 0) if max_khz else None,
        })

    cstates = []
    for st in sorted(glob.glob("/sys/devices/system/cpu/cpu0/cpuidle/state*")):
        cstates.append({
            "state": os.path.basename(st),
            "name": _read(st + "/name", "unknown"),
            "desc": _read(st + "/desc", ""),
            "latency_us": _num(st + "/latency"),
            "residency_us": _num(st + "/residency"),
            "usage_count": _num(st + "/usage"),
            "time_us": _num(st + "/time"),
            "disabled": _read(st + "/disable", "0") == "1",
        })

    numa_nodes = []
    for nd in sorted(glob.glob("/sys/devices/system/node/node[0-9]*")):
        numa_nodes.append({
            "node": os.path.basename(nd),
            "cpulist": _read(nd + "/cpulist", ""),
        })

    turbo = "Unknown"
    if os.path.exists("/sys/devices/system/cpu/intel_pstate/no_turbo"):
        turbo = "Enabled" if _read("/sys/devices/system/cpu/intel_pstate/no_turbo") == "0" else "Disabled"
    elif os.path.exists("/sys/devices/system/cpu/cpufreq/boost"):
        turbo = "Enabled" if _read("/sys/devices/system/cpu/cpufreq/boost") == "1" else "Disabled"

    hybrid_note = (
        f"Hybrid P-core ({pcore_list}) + E-core ({ecore_list})" if (pcore_list or ecore_list)
        else "Homogeneous symmetric cores"
    )

    return {
        "vendor": vendor,
        "model_name": first.get("model name", "Unknown"),
        "family": family,
        "model": model,
        "stepping": stepping,
        "microcode": microcode,
        "microarchitecture": generation,
        "sockets": len(phys_ids) or 1,
        "physical_cores": len(core_pairs) or len(topology),
        "logical_processors": len(topology),
        "smt_enabled": len(topology) > len(core_pairs),
        "hybrid_topology": hybrid_note,
        "scaling_driver": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver", "n/a"),
        "scaling_governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "n/a"),
        "turbo_boost": turbo,
        "virtualization": "VT-x (vmx)" if "vmx" in flags else ("AMD-V (svm)" if "svm" in flags else "Not detected"),
        "numa_nodes": numa_nodes,
        "cstates": cstates,
        "topology": topology,
        "flags": sorted(flags),
        "throttling": C.thermal_throttle_status(),
        "package_power_w": C.cpu_power_watts(),
        "vulnerabilities": C.cpu_vulnerabilities(),
        "source_note": "Topology, microcode, frequencies, C-states, and flags read directly from /proc/cpuinfo & sysfs; microarchitecture generation inferred from CPUID family/model.",
    }


# ---------------------------------------------------------------------------
# B & C. Registers, ISA Extensions, ALU, FPU, BIU & Execution Pipeline
# ---------------------------------------------------------------------------
def registers_and_isa() -> dict:
    arch = os.uname().machine
    raw = _read("/proc/cpuinfo")
    flags = set()
    for line in raw.splitlines():
        if line.startswith("flags") or line.startswith("Features"):
            flags.update(line.split(":", 1)[1].split())
            break

    is_x86_64 = arch in ("x86_64", "amd64")
    simd_width = (
        "512-bit (ZMM0-ZMM31)" if "avx512f" in flags
        else ("256-bit (YMM0-YMM15)" if ("avx2" in flags or "avx" in flags)
              else ("128-bit (XMM0-XMM15)" if "sse2" in flags else "Scalar"))
    )
    isa_groups = {
        "SIMD / Vector": [f for f in ("mmx", "sse", "sse2", "sse3", "ssse3", "sse4_1", "sse4_2", "avx", "avx2", "fma", "avx512f", "avx512dq", "avx512bw", "avx512vl", "asimd") if f in flags],
        "Crypto & Entropy": [f for f in ("aes", "pclmulqdq", "sha_ni", "rdrand", "rdseed") if f in flags],
        "Bit Manipulation": [f for f in ("bmi1", "bmi2", "popcnt", "lzcnt", "abm", "f16c") if f in flags],
        "Virtualization & Security": [f for f in ("vmx", "svm", "ept", "vpid", "smep", "smap", "nx", "ibrs", "ibpb", "stibp", "ssbd", "md_clear") if f in flags],
    }

    msr_available = os.path.exists("/dev/cpu/0/msr")
    architectural_registers = [
        {"group": "General-Purpose (GPR)", "width": "64-bit" if is_x86_64 else "32/64-bit", "registers": "RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8–R15" if is_x86_64 else "Architecture GPRs", "explanation": "Hold integer operands, pointers, and syscall/function arguments."},
        {"group": "Instruction & Stack Pointers", "width": "64-bit", "registers": "RIP, RSP, RFLAGS" if is_x86_64 else "PC, SP, PSTATE", "explanation": "RIP tracks instruction address; RSP points to top of call stack; RFLAGS holds ALU status flags."},
        {"group": "Segment Registers", "width": "16-bit selector + hidden descriptor", "registers": "CS, DS, ES, SS, FS, GS" if is_x86_64 else "N/A", "explanation": "In x86-64 long mode FS/GS provide thread-local storage (TLS) and per-CPU kernel offsets."},
        {"group": "SIMD / Vector Registers", "width": simd_width, "registers": "XMM0–XMM15 / YMM0–YMM15" + (" / ZMM0–ZMM31" if "avx512f" in flags else ""), "explanation": "Packed vector lanes for parallel floating-point, media, and cryptography math."},
        {"group": "Floating-Point Unit (x87)", "width": "80-bit extended", "registers": "ST(0)–ST(7), FPU Control/Status", "explanation": "Legacy stack-based scalar floating-point registers alongside SSE/AVX scalar ops."},
        {"group": "Control & Debug Registers", "width": "64-bit (Ring 0)", "registers": "CR0, CR2, CR3, CR4; DR0–DR7", "explanation": "Kernel-privileged paging, protection, and hardware breakpoint control registers."},
        {"group": "Model-Specific & PMU Registers", "width": "64-bit (Privileged)", "registers": f"IA32_APERF, IA32_MPERF, IA32_PMC*, MSR_PKG_ENERGY_STATUS (/dev/cpu/0/msr {'present' if msr_available else 'not loaded'})", "explanation": "Hardware performance-monitoring counters, thermal limits, and RAPL energy counters restricted to kernel/root."},
    ]

    return {
        "architecture": arch,
        "simd_width": simd_width,
        "isa_groups": isa_groups,
        "msr_module_loaded": msr_available,
        "registers": architectural_registers,
        "disclosure": (
            "Architectural register availability is inferred from OS CPUID feature flags. "
            "Linux does not expose live general-purpose, control, or arbitrary MSR register contents to unprivileged user-space processes."
        ),
    }


def alu_and_execution_units() -> dict:
    micro = cpu_microarchitecture()
    flags = set(micro["flags"])
    is_haswell = "Haswell" in micro["microarchitecture"]
    is_amd_zen = "AMD Zen" in micro["microarchitecture"]
    return {
        "microarchitecture": micro["microarchitecture"],
        "alu_fpu_biu": {
            "Execution Model": "Superscalar Out-of-Order Speculative Execution (Fetch -> Decode -> Rename/Dispatch -> Scheduler -> Execute -> Retire)",
            "Decode & Dispatch": "4-wide µop decode + µop cache (Haswell/Modern Intel)" if is_haswell or "avx2" in flags else "Superscalar instruction decode",
            "ALU (Integer Arithmetic/Logic)": (
                "Documented 4 Integer ALU ports (Ports 0, 1, 5, 6); supports BMI1/BMI2 bit manipulation & 64-bit integer ops"
                if is_haswell else ("Multiple scalar integer ALU pipes (Zen family)" if is_amd_zen else "Superscalar scalar integer ALUs")
            ),
            "FPU & Vector Units": (
                f"Scalar x87/IEEE-754 + {'2x 256-bit FMA/AVX2 vector pipes (Ports 0 & 1)' if 'fma' in flags else 'SIMD FP vector execution'} "
                f"(Single/Double/80-bit extended FP supported)"
            ),
            "BIU (Bus Interface Unit & Interconnect)": (
                "Integrated Memory Controller (IMC) + DMI 2.0/3.0 chipset link + on-die PCIe Gen3 Root Complex (not legacy Front-Side Bus)"
                if (micro["vendor"] == "GenuineIntel" and (micro["family"] or 0) >= 6)
                else ("On-die Unified Memory Controller + Infinity Fabric / PCIe Root Complex" if micro["vendor"] == "AuthenticAMD"
                      else "CPU Bus Interface Unit / System Interconnect")
            ),
            "Branch Prediction & Memory AGUs": (
                "2-level adaptive branch predictor + BTB + Return Stack Buffer; 2 Load + 1 Store AGUs"
                if is_haswell else "Hardware branch predictor + parallel Load/Store AGUs"
            ),
        },
        "measured_vs_static_note": (
            "Pipeline port counts, ALU/FPU layouts, and BIU topology reflect documented CPU architecture for your detected CPUID family/model. "
            "SysInsight never fabricates a live 'ALU utilization %'; live execution activity comes strictly from OS/PMU telemetry."
        ),
    }


# ---------------------------------------------------------------------------
# D. CPU Cache Hierarchy & Optional Hardware PMU Counters
# ---------------------------------------------------------------------------
def cache_hierarchy() -> list[dict]:
    caches = []
    for idx_dir in sorted(glob.glob("/sys/devices/system/cpu/cpu0/cache/index*")):
        lvl = _read(idx_dir + "/level")
        ctype = _read(idx_dir + "/type")
        size = _read(idx_dir + "/size")
        line_sz = _read(idx_dir + "/coherency_line_size")
        ways = _read(idx_dir + "/ways_of_associativity")
        sets = _read(idx_dir + "/number_of_sets")
        shared = _read(idx_dir + "/shared_cpu_list")
        policy = _read(idx_dir + "/write_policy", "n/a")
        caches.append({
            "level": f"L{lvl} {ctype}",
            "size": size or "n/a",
            "line_size": f"{line_sz} B" if line_sz else "n/a",
            "associativity": f"{ways}-way" if ways else "n/a",
            "sets": sets or "n/a",
            "shared_cpus": shared or "0",
            "write_policy": policy,
        })
    return caches


def hardware_pmu_counters(allow_prompt: bool = False) -> dict:
    paranoid = _read("/proc/sys/kernel/perf_event_paranoid", "unknown")
    perf_bin = shutil.which("perf")
    if not perf_bin:
        return {"available": False, "perf_event_paranoid": paranoid, "events": [], "reason": "'perf' CLI tool not installed (sudo apt install linux-tools-common)."}

    raw_err = ""
    if paranoid in ("-1", "0"):
        try:
            proc = subprocess.run(
                [perf_bin, "stat", "-x,", "-e", "cache-references,cache-misses,L1-dcache-loads,L1-dcache-load-misses,LLC-loads,LLC-load-misses", "-a", "--", "sleep", "0.2"],
                capture_output=True, text=True, timeout=5,
                env={**os.environ, "LC_ALL": "C", "LANG": "C", "LANGUAGE": "C"},
            )
            raw_err = proc.stderr or ""
        except Exception as exc:
            return {"available": False, "perf_event_paranoid": paranoid, "events": [], "reason": str(exc)}
    else:
        priv = PH.run_privileged("perf_stat_cache", ttl=30.0, allow_prompt=allow_prompt)
        if not priv.get("ok"):
            return {
                "available": False,
                "perf_event_paranoid": paranoid,
                "events": [],
                "reason": f"Kernel restricts hardware PMU counters (perf_event_paranoid={paranoid}). Unlock privileged diagnostics or adjust perf permissions.",
            }
        raw_err = priv.get("stderr", "")

    events = []
    for line in raw_err.splitlines():
        cols = [c.strip() for c in line.split(",")]
        if len(cols) >= 3 and cols[0].isdigit():
            events.append({"event": cols[2], "count": int(cols[0]), "note": cols[4] if len(cols) > 4 else ""})
    return {
        "available": bool(events),
        "perf_event_paranoid": paranoid,
        "events": events,
        "reason": "Live hardware PMU sample (250ms window)" if events else "PMU events unsupported on this CPU/VM.",
    }


# ---------------------------------------------------------------------------
# F. System Buses: PCIe Topology, SATA Links, USB Topology, NVMe/I2C/SPI/TB
# ---------------------------------------------------------------------------
def pcie_topology() -> list[dict]:
    items = []
    lspci_names = {}
    for line in C.run(["lspci", "-mm", "-D"]).splitlines():
        if not line.strip():
            continue
        slot = line.split()[0]
        q = re.findall(r'"([^"]*)"', line)
        if len(q) >= 3:
            lspci_names[slot] = (q[0], q[1], q[2])

    for dev in sorted(glob.glob("/sys/bus/pci/devices/*")):
        bdf = os.path.basename(dev)
        cur_spd = _read(dev + "/current_link_speed")
        max_spd = _read(dev + "/max_link_speed")
        cur_w = _read(dev + "/current_link_width")
        max_w = _read(dev + "/max_link_width")
        driver = os.path.basename(os.path.realpath(dev + "/driver")) if os.path.exists(dev + "/driver") else "unbound"
        rstat = _read(dev + "/power/runtime_status", "n/a")
        cls, vend, name = lspci_names.get(bdf, ("PCI Device", _read(dev + "/vendor"), _read(dev + "/device")))
        mismatch = False
        if cur_spd and max_spd and cur_spd != max_spd and rstat != "suspended":
            mismatch = True
        if cur_w and max_w and cur_w != max_w and rstat != "suspended":
            mismatch = True
        items.append({
            "bdf": bdf, "class": cls, "vendor": vend, "device": name,
            "driver": driver, "power_state": rstat,
            "current_link": f"{cur_spd} x{cur_w}" if cur_spd else "Root/Integrated",
            "max_link": f"{max_spd} x{max_w}" if max_spd else "—",
            "bottleneck_warning": "Down-negotiated (may reflect ASPM idle power saving)" if mismatch else "Optimal",
        })
    return items


def sata_links() -> list[dict]:
    links = []
    for p in sorted(glob.glob("/sys/class/ata_link/link*")):
        spd = _read(p + "/sata_spd", "unknown")
        if spd and spd != "<unknown>":
            links.append({"link": os.path.basename(p), "speed": spd})
    return links


def usb_topology() -> list[dict]:
    items = []
    for udir in sorted(glob.glob("/sys/bus/usb/devices/*")):
        name = os.path.basename(udir)
        if ":" in name:
            continue
        vid = _read(udir + "/idVendor")
        pid = _read(udir + "/idProduct")
        if not vid:
            continue
        items.append({
            "node": name,
            "bus": _read(udir + "/busnum", "?"),
            "dev": _read(udir + "/devnum", "?"),
            "vid_pid": f"{vid}:{pid}",
            "product": _read(udir + "/product") or _read(udir + "/manufacturer") or "USB Device",
            "version": _read(udir + "/version", "n/a"),
            "speed_mbps": _read(udir + "/speed", "n/a"),
            "max_power": _read(udir + "/bMaxPower", "n/a"),
        })
    return items


def system_buses_summary() -> dict:
    i2c_buses = [os.path.basename(p) for p in sorted(glob.glob("/sys/bus/i2c/devices/i2c-*"))]
    spi_devs = [os.path.basename(p) for p in sorted(glob.glob("/sys/bus/spi/devices/*"))]
    tb_devs = [os.path.basename(p) for p in sorted(glob.glob("/sys/bus/thunderbolt/devices/*"))]
    nvme_ctrls = [
        {"ctrl": os.path.basename(p), "model": _read(p + "/model"), "transport": _read(p + "/transport", "pcie"), "state": _read(p + "/state")}
        for p in sorted(glob.glob("/sys/class/nvme/nvme*"))
    ]
    return {
        "pcie_count": len(glob.glob("/sys/bus/pci/devices/*")),
        "usb_count": len(usb_topology()),
        "sata_links": sata_links(),
        "nvme_controllers": nvme_ctrls,
        "i2c_smbus": i2c_buses,
        "spi_devices": spi_devs,
        "thunderbolt_devices": tb_devs,
    }


# ---------------------------------------------------------------------------
# G. Interrupts, DMA & I/O Controller Intelligence
# ---------------------------------------------------------------------------
def interrupts_and_io() -> dict:
    raw = _read("/proc/interrupts")
    lines = raw.splitlines()
    top_irqs = []
    cpus = lines[0].split() if lines else []
    ncpu = len(cpus)
    for line in lines[1:]:
        parts = line.split(None, ncpu + 1)
        if len(parts) < ncpu + 1:
            continue
        irq_id = parts[0].rstrip(":")
        counts = []
        for x in parts[1:1 + ncpu]:
            counts.append(int(x) if x.isdigit() else 0)
        tot = sum(counts)
        if tot == 0:
            continue
        desc = parts[1 + ncpu] if len(parts) > 1 + ncpu else ""
        top_irqs.append({"irq": irq_id, "total": tot, "per_cpu": counts, "desc": desc})
    top_irqs.sort(key=lambda r: -r["total"])

    dma_raw = _read("/proc/dma").splitlines()
    io_sched = []
    for blk in sorted(glob.glob("/sys/block/*")):
        bname = os.path.basename(blk)
        if bname.startswith(("loop", "ram")):
            continue
        io_sched.append({
            "device": bname,
            "scheduler": _read(blk + "/queue/scheduler", "n/a"),
            "rotational": "HDD" if _read(blk + "/queue/rotational") == "1" else "SSD/Flash",
            "nr_requests": _read(blk + "/queue/nr_requests", "n/a"),
        })
    return {
        "cpu_columns": cpus,
        "top_interrupts": top_irqs[:30],
        "dma_channels": dma_raw or ["Legacy ISA DMA inactive (modern PCIe bus-master DMA used)"],
        "block_queues": io_sched,
    }
