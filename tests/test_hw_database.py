# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import os, struct
import fakesys
import hw_database as H

CPUINFO = """processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 60
model name\t: Intel(R) Core(TM) i7-4800MQ CPU @ 2.70GHz
stepping\t: 3
microcode\t: 0x28
flags\t\t: fpu sse sse2 ssse3 sse4_1 sse4_2 avx avx2 fma aes vmx est constant_tsc smep smap bmi1 bmi2 movbe popcnt cx16 lahf_lm f16c xsave lzcnt pclmulqdq
bugs\t\t: cpu_meltdown spectre_v1

processor\t: 1
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 60
"""


def test_haswell_identified_and_features(tmp_path):
    (tmp_path / "cpuinfo").write_text(CPUINFO)
    r = H.cpu_report(str(tmp_path), str(tmp_path / "sys"))
    assert r["codename"] == "Haswell" and r["process_nm"] == 22 and r["launch_year"] == 2013
    assert r["threads"] == 2 and r["model"].startswith("60 (0x3C")
    assert "avx2" in r["feature_groups"]["SIMD"] and "aes" in r["feature_groups"]["Crypto"] and "vmx" in r["feature_groups"]["Virtualization"]
    assert r["isa_level"] == "x86-64-v3"


def test_amd_ranges_and_unknown_are_honest():
    assert H.lookup_cpu("AuthenticAMD", 0x17, 0x71)["codename"].startswith("Zen 2")
    assert H.lookup_cpu("AuthenticAMD", 0x19, 0x21)["codename"].startswith("Zen 3")
    assert H.lookup_cpu("GenuineIntel", 6, 0xCF)["codename"] == "Emerald Rapids"
    u = H.lookup_cpu("GenuineIntel", 6, 0xFE)
    assert u["codename"] is None                       # never guesses
    assert H.lookup_cpu("AuthenticAMD", 0x17, 0x02)["codename"] is None


def test_isa_levels():
    assert H.isa_level({"sse4_2", "ssse3", "sse4_1", "popcnt", "cx16", "lahf_lm"}) == "x86-64-v2"
    assert H.isa_level({"sse2"}) == "x86-64-v1"


def test_caches_and_mitigations(tmp_path):
    s = str(tmp_path)
    for i, (lvl, typ, size) in enumerate([(1, "Data", "32K"), (1, "Instruction", "32K"), (2, "Unified", "256K"), (3, "Unified", "6144K")]):
        d = f"devices/system/cpu/cpu0/cache/index{i}"
        fakesys.w(s, d + "/level", lvl); fakesys.w(s, d + "/type", typ); fakesys.w(s, d + "/size", size)
    fakesys.w(s, "devices/system/cpu/vulnerabilities/meltdown", "Mitigation: PTI")
    fakesys.w(s, "devices/system/cpu/vulnerabilities/spectre_v2", "Vulnerable")
    fakesys.w(s, "devices/system/cpu/vulnerabilities/mds", "Not affected")
    c = H.cache_topology(s)
    assert [x["level"] for x in c] == ["L1", "L1", "L2", "L3"] and c[3]["size"] == "6144K"
    m = {x["name"]: x["severity"] for x in H.mitigations(s)}
    assert m == {"meltdown": "ok", "spectre v2": "high", "mds": "ok"}


def test_pci_devices_and_downgraded_link(tmp_path):
    s = str(tmp_path); b = "bus/pci/devices/0000:01:00.0"
    fakesys.w(s, b + "/vendor", "0x1002"); fakesys.w(s, b + "/device", "0x6663"); fakesys.w(s, b + "/class", "0x030000")
    fakesys.w(s, b + "/current_link_speed", "2.5 GT/s PCIe"); fakesys.w(s, b + "/max_link_speed", "8.0 GT/s PCIe")
    fakesys.w(s, b + "/current_link_width", "16"); fakesys.w(s, b + "/max_link_width", "16")
    d = H.pci_devices(s)[0]
    assert d["vendor"] == "AMD/ATI" and d["class"] == "VGA display" and d["id"] == "1002:6663" and d["link_downgraded"]


def make_edid(maker="DEL", name="LG LP173WF", wmm=382, hmm=215, px=1920, py=1080, year=2014):
    b = bytearray(128)
    b[:8] = b"\x00\xff\xff\xff\xff\xff\xff\x00"
    m = sum((ord(c) - 64) << s for c, s in zip(maker, (10, 5, 0)))
    b[8], b[9], b[17] = m >> 8, m & 255, year - 1990
    d = bytearray(18)
    d[0:2] = struct.pack("<H", 14100)
    d[2] = px & 255; d[4] = (px >> 8) << 4
    d[5] = py & 255; d[7] = (py >> 8) << 4
    d[12], d[13], d[14] = wmm & 255, hmm & 255, ((wmm >> 8) << 4) | (hmm >> 8)
    b[54:72] = d
    b[72:90] = b"\x00\x00\x00\xfc\x00" + name.encode().ljust(13, b" ")[:12] + b"\n"
    b[127] = (256 - sum(b[:127]) % 256) % 256
    return bytes(b)


def test_edid_parse(tmp_path):
    e = H.parse_edid(make_edid())
    assert e["maker"] == "DEL" and e["name"] == "LG LP173WF" and e["year"] == 2014
    assert (e["width_px"], e["height_px"]) == (1920, 1080) and e["size_inch"] == 17.3 and e["ppi"] == 128
    bad = bytearray(make_edid()); bad[20] ^= 1
    assert H.parse_edid(bytes(bad)) is None and H.parse_edid(b"junk") is None
    p = tmp_path / "class/drm/card0-eDP-1"; p.mkdir(parents=True); (p / "edid").write_bytes(make_edid())
    assert H.displays(str(tmp_path))[0]["connector"] == "eDP-1"


def test_memory_findings():
    slots = [{"populated": True, "locator": "DIMM A", "rated_speed": "1600 MT/s", "speed": "1333 MT/s", "size": "8 GB", "type": "DDR3"},
             {"populated": True, "locator": "DIMM B", "rated_speed": "1600 MT/s", "speed": "1600 MT/s", "size": "4 GB", "type": "DDR3"}]
    t = [f["title"] for f in H.memory_findings(slots)]
    assert any("DIMM A runs at 1333" in x for x in t) and "DIMMs have different sizes" in t
    assert H.memory_findings([]) == []
