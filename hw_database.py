# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Hardware identification: CPU codename/features/caches/mitigations, PCI devices, displays (EDID).

Reads /proc and sysfs only (roots injectable for tests). Lookup tables contain only entries that are well
established; anything else is reported as "not in database" rather than guessed.
"""
from __future__ import annotations

import glob
import os
import re

# (family, model) -> (codename, process nm, launch year). Intel family 6.
INTEL = {
    0x2A: ("Sandy Bridge", 32, 2011), 0x2D: ("Sandy Bridge-E/EP", 32, 2011),
    0x3A: ("Ivy Bridge", 22, 2012), 0x3E: ("Ivy Bridge-E/EP", 22, 2013),
    0x3C: ("Haswell", 22, 2013), 0x45: ("Haswell (ULT)", 22, 2013), 0x46: ("Haswell (GT3e)", 22, 2013),
    0x3F: ("Haswell-E/EP", 22, 2014),
    0x3D: ("Broadwell", 14, 2014), 0x47: ("Broadwell (GT3e)", 14, 2015), 0x4F: ("Broadwell-E/EP", 14, 2016),
    0x56: ("Broadwell-DE", 14, 2015),
    0x4E: ("Skylake (U/Y)", 14, 2015), 0x5E: ("Skylake (H/S)", 14, 2015), 0x55: ("Skylake-X / Cascade Lake", 14, 2017),
    0x8E: ("Kaby/Coffee/Whiskey Lake (U)", 14, 2016), 0x9E: ("Kaby/Coffee Lake (H/S)", 14, 2016),
    0xA5: ("Comet Lake (H/S)", 14, 2020), 0xA6: ("Comet Lake (U)", 14, 2020),
    0x7E: ("Ice Lake (U)", 10, 2019), 0x6A: ("Ice Lake-SP", 10, 2021), 0x6C: ("Ice Lake-D", 10, 2021),
    0x8C: ("Tiger Lake (U)", 10, 2020), 0x8D: ("Tiger Lake (H)", 10, 2021),
    0x97: ("Alder Lake (S)", 10, 2021), 0x9A: ("Alder Lake (P/H)", 10, 2021), 0xBE: ("Alder Lake-N", 10, 2023),
    0xB7: ("Raptor Lake (S)", 10, 2022), 0xBA: ("Raptor Lake (P)", 10, 2022), 0xBF: ("Raptor Lake (S)", 10, 2022),
    0xAA: ("Meteor Lake", 7, 2023), 0xAC: ("Meteor Lake", 7, 2023), 0xC5: ("Arrow Lake", 3, 2024), 0xC6: ("Arrow Lake", 3, 2024),
    0xBD: ("Lunar Lake", 3, 2024),
    0x8F: ("Sapphire Rapids", 10, 2023), 0xCF: ("Emerald Rapids", 7, 2023), 0xAD: ("Granite Rapids", 3, 2024),
    0x37: ("Bay Trail (Silvermont)", 22, 2013), 0x4C: ("Cherry Trail (Airmont)", 14, 2015),
    0x5C: ("Apollo Lake (Goldmont)", 14, 2016), 0x7A: ("Gemini Lake (Goldmont+)", 14, 2017),
    0x86: ("Snow Ridge / Tremont", 10, 2020), 0x96: ("Elkhart Lake (Tremont)", 10, 2021),
}

# AMD: family -> list of (model_lo, model_hi, codename, nm, year)
AMD = {
    0x10: [(0, 0xFF, "K10 (Phenom / Athlon II)", 45, 2008)],
    0x15: [(0x00, 0x0F, "Bulldozer", 32, 2011), (0x10, 0x1F, "Piledriver (Trinity)", 32, 2012),
           (0x30, 0x3F, "Steamroller (Kaveri)", 28, 2014), (0x60, 0x7F, "Excavator", 28, 2015)],
    0x16: [(0x00, 0x0F, "Jaguar", 28, 2013), (0x30, 0x3F, "Puma", 28, 2014)],
    0x17: [(0x01, 0x01, "Zen (Summit Ridge / Naples)", 14, 2017), (0x08, 0x08, "Zen+ (Pinnacle Ridge)", 12, 2018),
           (0x11, 0x11, "Zen (Raven Ridge)", 14, 2018), (0x18, 0x18, "Zen+ (Picasso)", 12, 2019),
           (0x31, 0x31, "Zen 2 (Rome)", 7, 2019), (0x60, 0x6F, "Zen 2 (Renoir)", 7, 2020),
           (0x70, 0x7F, "Zen 2 (Matisse)", 7, 2019), (0x90, 0x9F, "Zen 2 (Van Gogh)", 7, 2022)],
    0x19: [(0x01, 0x01, "Zen 3 (Milan)", 7, 2021), (0x08, 0x08, "Zen 3 (Chagall)", 7, 2022),
           (0x21, 0x21, "Zen 3 (Vermeer)", 7, 2020), (0x40, 0x4F, "Zen 3+ (Rembrandt)", 6, 2022),
           (0x50, 0x5F, "Zen 3 (Cezanne)", 7, 2021), (0x61, 0x61, "Zen 4 (Raphael)", 5, 2022),
           (0x10, 0x1F, "Zen 4 (Genoa)", 5, 2022), (0x74, 0x74, "Zen 4 (Phoenix)", 4, 2023),
           (0x70, 0x7F, "Zen 4 (Phoenix)", 4, 2023)],
    0x1A: [(0x00, 0x2F, "Zen 5 (Turin / Granite Ridge)", 4, 2024), (0x40, 0x7F, "Zen 5 (Strix / Krackan)", 4, 2024)],
}

FEATURE_GROUPS = [
    ("SIMD", ["sse", "sse2", "sse3", "ssse3", "sse4_1", "sse4_2", "avx", "avx2", "fma", "avx512f", "avx512bw", "avx512vl", "avx_vnni", "amx_tile"]),
    ("Crypto", ["aes", "pclmulqdq", "sha_ni", "vaes", "rdrand", "rdseed"]),
    ("Virtualization", ["vmx", "svm", "ept", "npt", "vnmi"]),
    ("Power / clocks", ["est", "tm2", "constant_tsc", "nonstop_tsc", "hwp", "hwp_epp", "ida", "arat", "cpb"]),
    ("Security", ["smep", "smap", "pku", "ibrs", "ibpb", "stibp", "ssbd", "md_clear", "flush_l1d", "cet_ss", "cet_ibt", "sgx"]),
    ("Other", ["x2apic", "pcid", "invpcid", "erms", "fsrm", "movbe", "bmi1", "bmi2", "popcnt", "lm"]),
]

PCI_CLASS = {
    "0300": "VGA display", "0302": "3D controller", "0280": "Network (other)", "0200": "Ethernet", "0206": "Network",
    "0403": "Audio", "0401": "Multimedia audio", "0106": "SATA controller", "0108": "NVMe controller", "0c03": "USB controller",
    "0604": "PCI bridge", "0600": "Host bridge", "0601": "ISA bridge", "0c05": "SMBus", "0780": "Communication",
    "0805": "SD host", "0c00": "FireWire", "1180": "Signal processing", "0500": "Memory controller",
}
VENDORS = {"8086": "Intel", "1002": "AMD/ATI", "10de": "NVIDIA", "14e4": "Broadcom", "10ec": "Realtek", "168c": "Qualcomm Atheros",
           "1969": "Qualcomm Atheros", "144d": "Samsung", "1b21": "ASMedia", "1912": "Renesas", "15b7": "SanDisk", "1c5c": "SK hynix",
           "2646": "Kingston", "1987": "Phison", "126f": "Silicon Motion", "1cc1": "ADATA", "c0a9": "Micron/Crucial"}


def _read(path: str, default: str = "") -> str:
    try:
        with open(path, errors="replace") as f:
            return f.read().strip()
    except OSError:
        return default


# --------------------------------------------------------------------------- CPU
def lookup_cpu(vendor: str, family: int, model: int) -> dict:
    if vendor == "GenuineIntel" and family == 6 and model in INTEL:
        n, nm, yr = INTEL[model]
        return {"codename": n, "process_nm": nm, "launch_year": yr}
    if vendor == "AuthenticAMD":
        for lo, hi, n, nm, yr in AMD.get(family, []):
            if lo <= model <= hi:
                return {"codename": n, "process_nm": nm, "launch_year": yr}
    return {"codename": None, "process_nm": None, "launch_year": None}


def parse_cpuinfo(text: str) -> dict:
    first: dict[str, str] = {}
    n_threads = 0
    for line in text.splitlines():
        if ":" not in line:
            if n_threads and not line.strip():
                pass
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        if k == "processor":
            n_threads += 1
        if k not in first:
            first[k] = v
    return {"vendor": first.get("vendor_id", ""), "family": int(first.get("cpu family", "0") or 0),
            "model": int(first.get("model", "0") or 0), "stepping": first.get("stepping", ""),
            "name": first.get("model name", ""), "microcode": first.get("microcode", ""),
            "flags": set(first.get("flags", first.get("Features", "")).split()), "threads": n_threads,
            "bugs": first.get("bugs", "").split()}


def cache_topology(sysroot: str = "/sys") -> list[dict]:
    out, seen = [], set()
    for d in sorted(glob.glob(os.path.join(sysroot, "devices/system/cpu/cpu0/cache/index*"))):
        lvl, typ, size = _read(d + "/level"), _read(d + "/type"), _read(d + "/size")
        if not size:
            continue
        key = (lvl, typ)
        if key in seen:
            continue
        seen.add(key)
        out.append({"level": f"L{lvl}", "type": typ, "size": size, "ways": _read(d + "/ways_of_associativity"),
                    "line": _read(d + "/coherency_line_size"), "shared_with": _read(d + "/shared_cpu_list")})
    return out


def mitigations(sysroot: str = "/sys") -> list[dict]:
    out = []
    for f in sorted(glob.glob(os.path.join(sysroot, "devices/system/cpu/vulnerabilities/*"))):
        v = _read(f)
        low = v.lower()
        sev = "ok" if low.startswith(("not affected", "mitigation")) else "med" if "vulnerable" in low else "info"
        if low.startswith("vulnerable"):
            sev = "high"
        out.append({"name": os.path.basename(f).replace("_", " "), "status": v, "severity": sev})
    return out


def cpu_report(proc_root: str = "/proc", sysroot: str = "/sys") -> dict:
    c = parse_cpuinfo(_read(os.path.join(proc_root, "cpuinfo")))
    info = lookup_cpu(c["vendor"], c["family"], c["model"])
    groups = {}
    for g, names in FEATURE_GROUPS:
        have = [n for n in names if n in c["flags"]]
        if have:
            groups[g] = have
    return {
        "name": c["name"], "vendor": c["vendor"], "family": f"{c['family']} (0x{c['family']:X})",
        "model": f"{c['model']} (0x{c['model']:X})", "stepping": c["stepping"], "microcode": c["microcode"],
        "codename": info["codename"] or "not in database", "process_nm": info["process_nm"], "launch_year": info["launch_year"],
        "threads": c["threads"], "feature_groups": groups, "caches": cache_topology(sysroot), "mitigations": mitigations(sysroot),
        "virtualized": "hypervisor" in c["flags"],
        "isa_level": isa_level(c["flags"]),
    }


def isa_level(flags: set) -> str:
    """x86-64 microarchitecture level (v1..v4) as defined by the psABI."""
    v2 = {"cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3"}
    v3 = v2 | {"avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "xsave"}
    v4 = v3 | {"avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"}
    for lvl, req in ((4, v4), (3, v3), (2, v2)):
        have = set(flags) | ({"abm"} if "lzcnt" in flags else set())
        if req <= have:
            return f"x86-64-v{lvl}"
    return "x86-64-v1"


# --------------------------------------------------------------------------- PCI
def pci_devices(sysroot: str = "/sys") -> list[dict]:
    out = []
    for d in sorted(glob.glob(os.path.join(sysroot, "bus/pci/devices/*"))):
        vid = _read(d + "/vendor")[2:].lower()
        did = _read(d + "/device")[2:].lower()
        cls = _read(d + "/class")[2:6].lower()
        drv = os.path.basename(os.path.realpath(d + "/driver")) if os.path.exists(d + "/driver") else ""
        cur, mx = _read(d + "/current_link_speed"), _read(d + "/max_link_speed")
        cw, mw = _read(d + "/current_link_width"), _read(d + "/max_link_width")
        slow = bool(cur and mx and cur != mx and (cw and mw and (cw != mw or cur != mx)))
        out.append({"slot": os.path.basename(d), "id": f"{vid}:{did}", "vendor": VENDORS.get(vid, vid),
                    "class": PCI_CLASS.get(cls, f"class {cls}"), "driver": drv or "(none)",
                    "link": f"{cur} x{cw}" if cur else "", "link_max": f"{mx} x{mw}" if mx else "", "link_downgraded": slow})
    return out


# --------------------------------------------------------------------------- displays (EDID)
def parse_edid(b: bytes) -> dict | None:
    if len(b) < 128 or b[:8] != b"\x00\xff\xff\xff\xff\xff\xff\x00":
        return None
    if sum(b[:128]) % 256:
        return None
    m = (b[8] << 8) | b[9]
    maker = "".join(chr(((m >> s) & 31) + 64) for s in (10, 5, 0))
    name = serial = ""
    for i in range(54, 126, 18):
        blk = b[i:i + 18]
        if blk[:3] == b"\x00\x00\x00":
            txt = blk[5:18].split(b"\n")[0].decode("ascii", "replace").strip()
            if blk[3] == 0xFC:
                name = txt
            elif blk[3] == 0xFF:
                serial = txt
    d = b[54:72]
    px = d[2] | ((d[4] & 0xF0) << 4)
    py = d[5] | ((d[7] & 0xF0) << 4)
    wmm = d[12] | ((d[14] & 0xF0) << 4)
    hmm = d[13] | ((d[14] & 0x0F) << 8)
    diag = ((wmm ** 2 + hmm ** 2) ** 0.5) / 25.4 if wmm and hmm else 0
    clock = (d[0] | d[1] << 8) / 100.0
    return {"maker": maker, "name": name or "(unnamed)", "serial": serial, "year": 1990 + b[17], "width_px": px, "height_px": py,
            "size_inch": round(diag, 1), "ppi": round(px / (wmm / 25.4)) if wmm else None, "pixel_clock_mhz": clock}


def displays(sysroot: str = "/sys") -> list[dict]:
    out = []
    for f in sorted(glob.glob(os.path.join(sysroot, "class/drm/card*-*/edid"))):
        try:
            with open(f, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        e = parse_edid(raw)
        if e:
            e["connector"] = os.path.basename(os.path.dirname(f)).split("-", 1)[1]
            out.append(e)
    return out


# --------------------------------------------------------------------------- RAM checks
def memory_findings(slots: list[dict]) -> list[dict]:
    """Findings from the DIMM list that collectors.memory_slots() already parses."""
    F = []
    pop = [s for s in slots if s.get("populated")]

    def mhz(x):
        m = re.search(r"(\d+)", str(x))
        return int(m.group(1)) if m else None
    for s in pop:
        r, c = mhz(s.get("rated_speed")), mhz(s.get("speed"))
        if r and c and c < r * 0.9:
            F.append({"severity": "low", "title": f"{s['locator']} runs at {c} MT/s but is rated {r} MT/s",
                      "detail": "The RAM is running slower than it is rated for (a slower module in the system, or a BIOS/XMP setting)."})
    sizes = {s.get("size") for s in pop}
    if len(pop) > 1 and len(sizes) > 1:
        F.append({"severity": "low", "title": "DIMMs have different sizes",
                  "detail": "Mixed sizes can force part of the memory out of dual-channel mode."})
    types = {s.get("type") for s in pop}
    if len(types) > 1:
        F.append({"severity": "med", "title": "Mixed memory types installed", "detail": ", ".join(sorted(map(str, types)))})
    return F
