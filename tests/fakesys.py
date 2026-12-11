# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Build a fake /sys that looks like a Dell Precision M6800 (Intel HD4600 + AMD FirePro M6100)."""
import os


def w(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(str(text))


def build(root, gpu_awake=True, cpu_temp=61000, fan=2400, rapl_uj=1_000_000):
    h = "class/hwmon"
    w(root, f"{h}/hwmon0/name", "coretemp")
    w(root, f"{h}/hwmon0/temp1_label", "Package id 0"); w(root, f"{h}/hwmon0/temp1_input", cpu_temp)
    for i in range(4):
        w(root, f"{h}/hwmon0/temp{i+2}_label", f"Core {i}"); w(root, f"{h}/hwmon0/temp{i+2}_input", cpu_temp - 3000 + i * 500)
    w(root, f"{h}/hwmon1/name", "dell_smm")
    w(root, f"{h}/hwmon1/fan1_label", "Processor Fan"); w(root, f"{h}/hwmon1/fan1_input", fan)
    w(root, f"{h}/hwmon1/fan2_label", "Video Fan"); w(root, f"{h}/hwmon1/fan2_input", 0)
    w(root, f"{h}/hwmon1/temp1_label", "CPU"); w(root, f"{h}/hwmon1/temp1_input", cpu_temp - 5000)
    w(root, f"{h}/hwmon2/name", "amdgpu")
    w(root, f"{h}/hwmon2/temp1_label", "edge"); w(root, f"{h}/hwmon2/temp1_input", 55000)
    w(root, f"{h}/hwmon3/name", "nvme")
    w(root, f"{h}/hwmon3/temp1_label", "Composite"); w(root, f"{h}/hwmon3/temp1_input", 38000)
    w(root, f"{h}/hwmon4/name", "nvme")                      # duplicate chip name -> "#2"
    w(root, f"{h}/hwmon4/temp1_label", "Composite"); w(root, f"{h}/hwmon4/temp1_input", 41000)
    w(root, f"{h}/hwmon5/name", "broken")
    w(root, f"{h}/hwmon5/temp1_input", "garbage")           # must be skipped, not crash
    w(root, f"{h}/hwmon5/temp2_input", "-274000")           # absurd value -> filtered
    # cpu freq
    for i in range(4):
        w(root, f"devices/system/cpu/cpu{i}/cpufreq/scaling_cur_freq", 2400000 + i * 100000)
        w(root, f"devices/system/cpu/cpu{i}/thermal_throttle/core_throttle_count", 2)
        w(root, f"devices/system/cpu/cpu{i}/thermal_throttle/package_throttle_count", 1)
    # rapl
    w(root, "class/powercap/intel-rapl:0/name", "package-0")
    w(root, "class/powercap/intel-rapl:0/energy_uj", rapl_uj)
    w(root, "class/powercap/intel-rapl:0/max_energy_range_uj", 262_143_328_850)
    # gpu
    d = "class/drm/card0/device"
    w(root, f"{d}/power/runtime_status", "active" if gpu_awake else "suspended")
    w(root, f"{d}/gpu_busy_percent", 37); w(root, f"{d}/mem_busy_percent", 12)
    w(root, f"{d}/mem_info_vram_used", 512 * 1048576); w(root, f"{d}/mem_info_vram_total", 4096 * 1048576)
    w(root, f"{d}/pp_dpm_sclk", "0: 300Mhz\n1: 600Mhz *\n2: 800Mhz\n")
    w(root, f"{d}/pp_dpm_mclk", "0: 150Mhz\n1: 1250Mhz *\n")
    os.makedirs(os.path.join(root, "drivers/amdgpu"), exist_ok=True)
    link = os.path.join(root, d, "driver")
    if not os.path.lexists(link):
        os.symlink(os.path.join(root, "drivers/amdgpu"), link)
    # battery: 33% health, cycle_count 0 (Dell: not reported)
    b = "class/power_supply/BAT0"
    w(root, f"{b}/capacity", 78); w(root, f"{b}/voltage_now", 11_800_000); w(root, f"{b}/current_now", 1_500_000)
    w(root, f"{b}/charge_full", 2_981_000); w(root, f"{b}/charge_full_design", 9_000_000); w(root, f"{b}/cycle_count", 0)
