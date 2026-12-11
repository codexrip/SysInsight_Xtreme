# SysInsight Extreme — Security model

This document describes what the code actually does. Each claim below is covered by a test in `tests/` unless marked otherwise.

## Privilege model
- The GUI and every CLI mode run **as the normal user**. Nothing is ever auto-elevated; the launcher never calls `sudo`/`pkexec` by itself.
- Root-only data (DMI memory details, SMART, firewall rules, kernel/auth journal, open-port owners) is read by one helper, `sysinsight-helper`, run through **pkexec**, one action at a time or in a single "unlock" bundle (one password prompt).
- The helper accepts only a fixed **allowlist** of read-only actions. It has no action that writes, deletes, installs, or runs arbitrary commands. Device arguments must match a strict `/dev/...` regular expression.
- The helper refuses to run as root unless it is executed from a **root-owned, not group/world-writable** installed path. A copy unpacked in a user's home folder is refused.
- Stress and native stability tests run as the user, stop on temperature/battery limits, and kill their child processes.

## What it does not do
- It contains no network libraries (HTTP, sockets for remote services). This is checked by a test.
- It does not modify system settings, fan curves, voltages or firmware.

## Network activity (all optional)
- Internet checks (DNS lookup + ping of 1.1.1.1): **off by default**, toggle in Settings.
- LAN device scan (ping sweep): **off by default**.
- Gateway ping for the latency display is local-network only.

## Reports
- Technical reports contain everything. **Customer mode** redacts serial numbers/UUIDs/service tags, Wi-Fi names, MAC and IP addresses, host name and user name. Review a report before sending it: redaction is pattern-based and may miss unusual identifiers.

## Not yet verified (be honest about these)
- Behaviour on distributions other than Ubuntu/Debian-family, on Wayland, and on real hardware other than the author's test machine.
- No third-party security audit has been done.

## Reporting a vulnerability
Please use GitHub's **Report a vulnerability** button on the Security tab of https://github.com/codexrip/SysInsight_Xtreme (private reporting must be enabled in the repository settings). Do not open public issues for vulnerabilities. Target: acknowledge within 7 days.
