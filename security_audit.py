# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""SysInsight Extreme v0.2.0 Security Center & Multi-Firewall Auditor (Section 17).

Evidence-based auditing across:
  - Multiple firewall stacks: UFW, nftables, iptables, firewalld (never assumes UFW alone)
  - Account security: UID 0, login shells, sudo/admin groups, SSH daemon config, auth logs
  - System security: Secure Boot, TPM, LUKS encryption, CPU mitigations, sensitive perms
  - Exposure & runtime: listening ports, risky processes, autostart/cron hooks, updates

Every finding provides severity, description, evidence, detection method, confidence,
potential impact, recommended remediation, and confirmed/suspected/informational status.
"""
from __future__ import annotations

import glob
import os
import re
import stat

import collectors as C
import privileged_helper as PH
import tracker as T


def audit_firewalls(allow_prompt: bool = False) -> dict:
    """Inspect UFW, nftables, iptables, and firewalld independently."""
    stacks: list[dict] = []
    any_active = False

    # 1. UFW (Note: systemd ufw.service is oneshot RemainAfterExit=yes, so it can read 'active' even when ufw is disabled!)
    try:
        ufw_svc = C.run(["systemctl", "is-active", "ufw"])
        ufw_installed = C.have("ufw")
        ufw_rules = ""
        if ufw_installed and (allow_prompt or os.geteuid() == 0):
            priv = PH.run_privileged("ufw_status", ttl=120.0, allow_prompt=allow_prompt)
            if priv.get("ok"):
                ufw_rules = priv.get("stdout", "")
        rules_low = ufw_rules.lower()
        ufw_conf = C.read("/etc/ufw/ufw.conf", "").lower()
        if "status: active" in rules_low or (not ufw_rules and "enabled=yes" in ufw_conf and ufw_svc == "active"):
            any_active = True
            stacks.append({
                "stack": "UFW", "installed": True, "state": "Active",
                "policy": ufw_rules.splitlines()[0] if ufw_rules else "ufw enabled (/etc/ufw/ufw.conf)",
                "evidence": "ufw status verbose -> active" if ufw_rules else "ufw.conf ENABLED=yes",
            })
        elif "status: inactive" in rules_low or (not ufw_rules and "enabled=no" in ufw_conf) or (ufw_installed and ufw_svc != "active"):
            stacks.append({
                "stack": "UFW", "installed": True, "state": "Inactive",
                "policy": "Installed but disabled",
                "evidence": "ufw status -> inactive" if "status: inactive" in rules_low else (
                    "ufw.conf ENABLED=no" if "enabled=no" in ufw_conf else f"systemctl is-active ufw -> {ufw_svc or 'inactive'}"
                ),
            })
        elif ufw_installed:
            stacks.append({
                "stack": "UFW", "installed": True, "state": "Unknown (root needed)",
                "policy": "Root required to confirm UFW rule status",
                "evidence": f"systemctl is-active ufw -> {ufw_svc or 'unknown'}",
            })
    except Exception as e:
        stacks.append({"stack": "UFW", "installed": False, "state": "Error", "policy": str(e), "evidence": "audit error"})

    # 2. firewalld
    try:
        fwd_svc = C.run(["systemctl", "is-active", "firewalld"])
        if C.have("firewalld") or fwd_svc == "active":
            is_act = fwd_svc == "active"
            if is_act:
                any_active = True
            stacks.append({
                "stack": "firewalld", "installed": True,
                "state": "Active" if is_act else "Inactive",
                "policy": "Zone-based firewalld",
                "evidence": f"systemctl is-active firewalld -> {fwd_svc or 'inactive'}",
            })
    except Exception:
        pass

    # 3. nftables
    try:
        nft_svc = C.run(["systemctl", "is-active", "nftables"])
        nft_has = C.have("nft")
        nft_detail = ""
        nft_active = nft_svc == "active"
        if nft_has:
            priv = PH.run_privileged("nft_ruleset", ttl=120.0, allow_prompt=allow_prompt)
            if priv.get("ok") and priv.get("stdout", "").strip():
                out = priv["stdout"]
                if '"chain"' in out or "chain " in out:
                    nft_active = True
                    any_active = True
                    nft_detail = f"Ruleset loaded ({len(out.splitlines())} lines)"
                else:
                    nft_detail = "Empty nftables ruleset"
            elif os.path.exists("/etc/nftables.conf"):
                nft_detail = "nftables installed; root needed to inspect live ruleset"
        if nft_has or nft_active:
            stacks.append({
                "stack": "nftables", "installed": nft_has,
                "state": "Active" if nft_active else ("Unknown (root needed)" if not nft_detail or "root needed" in nft_detail else "Inactive"),
                "policy": nft_detail or f"service={nft_svc or 'inactive'}",
                "evidence": "nft list ruleset / systemctl nftables",
            })
    except Exception:
        pass

    # 4. iptables
    try:
        ipt_has = C.have("iptables")
        ipt_detail = ""
        ipt_active = False
        if ipt_has:
            priv = PH.run_privileged("iptables_rules", ttl=120.0, allow_prompt=allow_prompt)
            if priv.get("ok"):
                rules = [l for l in priv.get("stdout", "").splitlines() if l.strip()]
                non_default = [l for l in rules if not l.startswith("-P ") or "DROP" in l or "REJECT" in l]
                if non_default:
                    ipt_active = True
                    any_active = True
                ipt_detail = f"{len(rules)} rule line(s)"
            else:
                ipt_detail = "Root required to dump iptables -S"
            stacks.append({
                "stack": "iptables", "installed": True,
                "state": "Active" if ipt_active else "Unknown (root needed)" if "Root required" in ipt_detail else "Default/Empty",
                "policy": ipt_detail,
                "evidence": "iptables -S",
            })
    except Exception:
        pass

    summary = "Protected (" + ", ".join(s["stack"] for s in stacks if s["state"] == "Active") + ")" if any_active else (
        "Unconfirmed (run as root to inspect nftables/iptables)" if any("Unknown" in s["state"] for s in stacks)
        else "No active host firewall detected"
    )
    return {"any_active": any_active, "summary": summary, "stacks": stacks}


def audit_accounts(allow_prompt: bool = False) -> dict:
    uid0 = []
    login_users = []
    for line in C.read("/etc/passwd").splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, _, uid, _, _, home, shell = parts[:7]
        if uid == "0":
            uid0.append(user)
        if not shell.endswith(("nologin", "false", "/bin/sync")):
            login_users.append({"user": user, "uid": uid, "home": home, "shell": shell})

    sudo_members = []
    for line in C.read("/etc/group").splitlines():
        parts = line.split(":")
        if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin"):
            for m in parts[3].split(","):
                if m.strip():
                    sudo_members.append(f"{m.strip()} ({parts[0]})")

    ssh_cfg = {
        "PermitRootLogin": C._ssh_setting("PermitRootLogin", "prohibit-password"),
        "PasswordAuthentication": C._ssh_setting("PasswordAuthentication", "yes"),
        "PermitEmptyPasswords": C._ssh_setting("PermitEmptyPasswords", "no"),
    }

    auth_failures = []
    if allow_prompt or os.geteuid() == 0:
        priv = PH.run_privileged("journal_auth", ttl=120.0, allow_prompt=allow_prompt)
        if priv.get("ok"):
            for line in priv.get("stdout", "").splitlines():
                if any(k in line.lower() for k in ("failed", "invalid user", "authentication failure")):
                    auth_failures.append(line)
        if not auth_failures and os.geteuid() == 0 and os.path.exists("/var/log/auth.log"):
            try:
                with open("/var/log/auth.log", encoding="utf-8", errors="replace") as fh:
                    lines = fh.readlines()[-300:]
                for line in lines:
                    if any(k in line.lower() for k in ("failed", "invalid user", "authentication failure")):
                        auth_failures.append(line.strip())
            except Exception:
                pass

    return {
        "uid0_accounts": uid0,
        "login_users": login_users,
        "sudo_members": sudo_members,
        "ssh_config": ssh_cfg,
        "auth_failures": auth_failures[-25:],
    }


def _file_perm_checks() -> list[dict]:
    issues = []
    checks = [
        ("/etc/shadow", 0o640, "Shadow password hashes"),
        ("/etc/sudoers", 0o440, "Sudoers privilege configuration"),
    ]
    for path, max_mode, desc in checks:
        try:
            st = os.stat(path)
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o007:
                issues.append({
                    "severity": "HIGH",
                    "title": f"World-accessible permissions on {path}",
                    "detail": f"{desc} file mode is {oct(mode)}, readable/writable by other users.",
                    "evidence": f"stat {path} -> mode {oct(mode)} (expected <= {oct(max_mode)})",
                    "action": f"Tighten permissions with: sudo chmod {oct(max_mode)[2:]} {path}",
                })
        except Exception:
            pass
    ssh_dir = str(T.USER_HOME / ".ssh")
    if os.path.isdir(ssh_dir):
        for keyf in glob.glob(os.path.join(ssh_dir, "id_*")):
            if keyf.endswith(".pub"):
                continue
            try:
                mode = stat.S_IMODE(os.stat(keyf).st_mode)
                if mode & 0o077:
                    issues.append({
                        "severity": "MEDIUM",
                        "title": f"Permissive SSH private key mode: {os.path.basename(keyf)}",
                        "detail": f"Private key mode {oct(mode)} is accessible to group/others.",
                        "evidence": f"{keyf} -> {oct(mode)}",
                        "action": f"Restrict key permissions: chmod 600 {keyf}",
                    })
            except Exception:
                pass
    return issues


def run_security_audit(
    procs=None,
    ports=None,
    auto=None,
    allow_prompt: bool = False,
    upgradable_count: int | None = None,
    failed_units: list[str] | None = None,
    kernel_errs: list[str] | None = None,
) -> dict:
    """Comprehensive structured security audit returning findings + firewall + account metadata."""
    findings: list[dict] = []

    def add(
        sev: str,
        category: str,
        title: str,
        detail: str,
        evidence: str,
        method: str,
        confidence: str,
        impact: str,
        action: str,
        confirmed_status: str,
    ) -> None:
        findings.append({
            "severity": sev,
            "category": category,
            "title": title,
            "detail": detail,
            "evidence": evidence,
            "detection_method": method,
            "confidence": confidence,
            "impact": impact,
            "action": action,
            "confirmed_status": confirmed_status,
        })

    # 1. Firewall audit (UFW + nftables + iptables + firewalld)
    fw = {"any_active": False, "summary": "Unavailable", "stacks": []}
    try:
        fw = audit_firewalls(allow_prompt=allow_prompt)
        if fw["any_active"]:
            add(
                "INFORMATIONAL", "Firewall", "Host firewall active",
                fw["summary"], "; ".join(f"{s['stack']}={s['state']}" for s in fw["stacks"]),
                "systemd + nft/iptables/ufw inspection", "High",
                "Inbound unsolicited traffic is filtered according to active policy.",
                "Periodically review open listening ports.", "Confirmed",
            )
        elif any("Unknown" in s["state"] for s in fw["stacks"]):
            add(
                "UNKNOWN", "Firewall", "Firewall policy partially unverified without root",
                "UFW is inactive, and kernel nftables/iptables rules require root privileges to verify.",
                fw["summary"], "systemctl + unprivileged firewall check", "Low",
                "Unable to confirm whether nftables or iptables enforces inbound filtering.",
                "Launch SysInsight with root privileges to inspect live nftables/iptables rulesets.",
                "Suspected",
            )
        else:
            add(
                "MEDIUM", "Firewall", "No active host firewall rules detected",
                "UFW, firewalld, nftables, and iptables show no active filtering policy.",
                fw["summary"], "Multi-stack firewall inspection", "High",
                "Listening services on non-loopback interfaces may be reachable on the LAN.",
                "Enable firewall protection (e.g. `sudo ufw enable`) or configure nftables.",
                "Confirmed",
            )
    except Exception as e:
        add("UNKNOWN", "Firewall", "Firewall audit failed", str(e), "audit_firewalls", "Multi-stack firewall inspection", "Low", "Could not verify firewall policy.", "Inspect firewall status manually.", "Suspected")

    # 2. Listening ports & exposure
    try:
        ports = ports if ports is not None else C.listening()
        exposed = [p for p in ports if p.get("exposed") and p.get("proto") == "TCP"]
        # One finding per service/port: the same daemon is usually bound on both IPv4 (0.0.0.0) and IPv6 (::)
        by_key: dict[tuple, dict] = {}
        for p in exposed:
            k = (p["port"], p.get("process"))
            if k in by_key:
                by_key[k]["_addrs"].append(p["address"])
            else:
                by_key[k] = dict(p, _addrs=[p["address"]])
        unique = list(by_key.values())
        for p in unique:
            if p["port"] in C.RISKY_PORTS:
                sev = "CRITICAL" if p["port"] in (23, 512, 513, 514, 5900, 6379, 27017) else "HIGH"
                proc = p.get("process") or ""
                known = bool(proc) and not proc.startswith("(")
                who = proc if known else f"the service on port {p['port']}"
                addrs = ", ".join(dict.fromkeys(p["_addrs"]))
                add(
                    sev, "Network Exposure",
                    f"Sensitive service exposed: {C.RISKY_PORTS[p['port']]} on port {p['port']}",
                    f"Bound to {addrs} (reachable outside localhost).",
                    f"{p['proto']} {addrs}:{p['port']} pid={p['pid']} proc={proc or 'unknown (unlock root to see)'}",
                    "psutil/ss socket binding analysis", "High",
                    "Remote hosts on LAN/network can attempt connections to this service.",
                    f"Bind {who} to 127.0.0.1 (its configuration file) or block TCP port {p['port']} in the firewall.",
                    "Confirmed",
                )
        if unique:
            add(
                "INFORMATIONAL", "Network Exposure",
                f"{len(unique)} network-reachable TCP service(s)",
                ", ".join(f"{p['port']}/{p.get('process') or '?'}" for p in unique[:12]),
                "Socket table scan", "psutil/ss socket binding analysis", "High",
                "Services listening on wildcard or LAN interfaces.",
                "Ensure each exposed port is intentionally shared.", "Informational",
            )
    except Exception as e:
        ports = []
        add("UNKNOWN", "Network Exposure", "Listening socket scan partial", str(e), "listening()", "Socket scan", "Low", "Could not enumerate sockets.", "Check ss -tulpn manually.", "Suspected")

    # 3. Account & SSH security
    accts = {"uid0_accounts": ["root"], "login_users": [], "sudo_members": [], "ssh_config": {}, "auth_failures": []}
    try:
        accts = audit_accounts(allow_prompt=allow_prompt)
        non_root_uid0 = [u for u in accts["uid0_accounts"] if u != "root"]
        if non_root_uid0:
            add(
                "CRITICAL", "Accounts",
                f"Non-root UID 0 account detected: {', '.join(non_root_uid0)}",
                "Accounts with UID 0 possess unrestricted superuser privileges.",
                f"/etc/passwd UID 0 users: {accts['uid0_accounts']}",
                "/etc/passwd inspection", "High",
                "Unauthorized full root access.", "Audit /etc/passwd immediately.", "Confirmed",
            )

        if any(p.get("port") == 22 and p.get("exposed") for p in ports):
            ssh = accts["ssh_config"]
            if ssh.get("PermitEmptyPasswords") == "yes":
                add(
                    "CRITICAL", "SSH", "SSH permits empty passwords",
                    "PermitEmptyPasswords yes in sshd configuration.", "sshd_config",
                    "SSH config audit", "High", "Passwordless remote login exposure.",
                    "Set PermitEmptyPasswords no and restart ssh.", "Confirmed",
                )
            if ssh.get("PermitRootLogin") == "yes":
                add(
                    "HIGH", "SSH", "SSH allows direct root login",
                    "PermitRootLogin yes found in sshd_config.", "PermitRootLogin=yes",
                    "SSH config audit", "High", "Enables brute-force attacks directly against root.",
                    "Set PermitRootLogin prohibit-password or no.", "Confirmed",
                )
            if ssh.get("PasswordAuthentication") == "yes":
                add(
                    "LOW", "SSH", "SSH password authentication enabled",
                    "Key-based SSH is more resistant to credential stuffing than passwords.",
                    "PasswordAuthentication=yes", "SSH config audit", "High",
                    "Higher brute-force surface if exposed beyond trusted LAN.",
                    "Prefer SSH public-key authentication.", "Confirmed",
                )

        if accts["auth_failures"]:
            add(
                "MEDIUM", "Authentication",
                f"{len(accts['auth_failures'])} recent SSH/authentication failure log(s)",
                "Failed login or invalid user attempts logged by sshd/PAM.",
                accts["auth_failures"][-1][:180], "journalctl auth log", "Medium",
                "May reflect typos or automated probing.",
                "Review journalctl -u ssh and consider fail2ban if internet-facing.", "Confirmed",
            )
    except Exception as e:
        add("UNKNOWN", "Accounts", "Account & SSH check partial", str(e), "audit_accounts", "Account audit", "Low", "Could not inspect all account files.", "Inspect /etc/passwd & sshd_config.", "Suspected")

    # 4. System security: Secure Boot, TPM, Disk Encryption, Mitigations, File perms
    try:
        sysi = C.system_info(allow_prompt=False)
        sb = sysi.get("Secure Boot", "").lower()
        if "disabled" in sb:
            add(
                "LOW", "Firmware Security", "Secure Boot is disabled",
                "UEFI Secure Boot signature verification is turned off.",
                sysi.get("Secure Boot", ""), "mokutil --sb-state", "High",
                "Unsigned bootloaders or kernel modules are not blocked at UEFI boot.",
                "Enable Secure Boot in UEFI setup if dual-boot drivers permit.", "Confirmed",
            )
        elif "enabled" in sb:
            add(
                "INFORMATIONAL", "Firmware Security", "Secure Boot enabled",
                sysi.get("Secure Boot", ""), "mokutil --sb-state", "High",
                "Boot chain integrity verification active.", "No action needed.", "Confirmed",
            )

        if os.path.exists("/sys/class/tpm/tpm0"):
            ver = C.read("/sys/class/tpm/tpm0/tpm_version_major", "present")
            add(
                "INFORMATIONAL", "Hardware Security", f"TPM device detected (TPM {ver})",
                "Hardware Trusted Platform Module exposed by Linux kernel.",
                "/sys/class/tpm/tpm0", "sysfs TPM check", "High",
                "Supports hardware key sealing and measured boot.", "No action needed.", "Confirmed",
            )
        else:
            add(
                "INFORMATIONAL", "Hardware Security", "No TPM device exposed",
                "No /sys/class/tpm/tpm0 interface present (common on older BIOS/workstations).",
                "sysfs tpm0 absent", "sysfs TPM check", "High",
                "Hardware-backed TPM key sealing unavailable.", "Optional depending on threat model.", "Confirmed",
            )

        if "crypt" in C.run(["lsblk", "-o", "TYPE"]):
            add(
                "INFORMATIONAL", "Storage Security", "LUKS disk encryption detected",
                "Block storage uses device-mapper encryption.", "lsblk TYPE=crypt",
                "lsblk storage layout check", "High",
                "Data at rest is protected against physical drive theft.", "No action needed.", "Confirmed",
            )
        else:
            add(
                "LOW", "Storage Security", "Full-disk encryption (LUKS) not detected",
                "Root filesystem does not appear wrapped in dm-crypt/LUKS.", "lsblk has no crypt device",
                "lsblk storage layout check", "Medium",
                "Unencrypted partitions can be read if the laptop/drive is lost.",
                "Use LUKS encryption for sensitive portable workstations.", "Confirmed",
            )
    except Exception as e:
        add("UNKNOWN", "Hardware Security", "Firmware/TPM/LUKS check partial", str(e), "system_info/lsblk", "Hardware security check", "Low", "Partial security metadata.", "Inspect BIOS/lsblk manually.", "Suspected")

    # CPU kernel mitigations
    vulns = []
    try:
        vulns = C.cpu_vulnerabilities()
        vuln_exposed = [v for v in vulns if v["vulnerable"]]
        if vuln_exposed:
            add(
                "MEDIUM", "CPU Mitigations",
                f"{len(vuln_exposed)} CPU vulnerability mitigation(s) incomplete/disabled",
                ", ".join(f"{v['name']} ({v['status']})" for v in vuln_exposed[:4]),
                "/sys/devices/system/cpu/vulnerabilities/*", "sysfs CPU vulnerability audit", "High",
                "Speculative execution side-channel mitigations are not fully active.",
                "Keep linux-firmware / intel-microcode updated and avoid `mitigations=off`.", "Confirmed",
            )
        elif vulns:
            add(
                "INFORMATIONAL", "CPU Mitigations",
                f"All {len(vulns)} kernel CPU vulnerability entries mitigated / unaffected",
                "Kernel mitigation table shows zero unmitigated vulnerabilities.",
                "/sys/devices/system/cpu/vulnerabilities/*", "sysfs CPU vulnerability audit", "High",
                "Kernel side-channel protections active.", "Keep microcode packages updated.", "Confirmed",
            )
    except Exception:
        pass

    try:
        for perm in _file_perm_checks():
            add(
                perm["severity"], "File Permissions", perm["title"], perm["detail"],
                perm["evidence"], "POSIX file mode check", "High",
                "Weak file permissions can expose secrets or escalation paths.", perm["action"], "Confirmed",
            )
    except Exception:
        pass

    # 5. Software & runtime hygiene
    try:
        pk = upgradable_count if upgradable_count is not None else C.packages_upgradable_count()
        if pk:
            add(
                "MEDIUM" if pk >= 20 else "LOW", "Software Patches",
                f"{pk} package update(s) pending",
                "Newer package versions (often including security patches) are available in APT.",
                f"apt list --upgradable -> {pk}", "APT package check", "High",
                "Unpatched user-space or kernel vulnerabilities remain open.",
                "Run: sudo apt update && sudo apt upgrade", "Confirmed",
            )
        else:
            add(
                "INFORMATIONAL", "Software Patches", "System APT packages up to date",
                "No pending APT upgrades detected.", "apt list --upgradable -> 0",
                "APT package check", "High", "Packages match configured repository heads.",
                "No action needed.", "Confirmed",
            )
    except Exception:
        pass

    if os.path.exists("/var/run/reboot-required"):
        add(
            "LOW", "System Patching", "Reboot pending to activate kernel/library updates",
            "Updated kernel or core libraries are waiting for a system restart.",
            "/var/run/reboot-required present", "Debian/Ubuntu reboot flag", "High",
            "Running kernel remains on previous version until reboot.",
            "Reboot at your convenience.", "Confirmed",
        )

    try:
        procs = procs if procs is not None else C.processes(0.15)
        for p in procs:
            if p.get("level") == "high":
                add(
                    "HIGH", "Process Behavior",
                    f"Investigation signal on process: {p['name']} (PID {p['pid']})",
                    f"{p['why']}. Heuristic investigation signal only — not definitive proof of malware.",
                    p.get("exe") or p.get("cmd", ""), "Process path & cmdline heuristic", "Medium",
                    "Unexpected binary path, deleted executable, or miner-like command line.",
                    "Verify package ownership (`dpkg -S`) and parent PID before taking action.", "Suspected",
                )
            elif p.get("level") == "med":
                add(
                    "MEDIUM", "Process Behavior",
                    f"Unusual execution path: {p['name']} (PID {p['pid']})",
                    f"{p['why']}. Heuristic signal only.",
                    p.get("exe") or p.get("cmd", ""), "Process path heuristic", "Low",
                    "Runs from temporary or privileged-home directory.",
                    "Confirm whether this is a trusted script or tool.", "Suspected",
                )
    except Exception:
        pass

    try:
        auto = auto if auto is not None else C.autostart_items()
        for a in auto:
            if a.get("risky"):
                add(
                    "HIGH", "Startup Persistence",
                    f"Unusual autostart command: {a['name']}",
                    "Autostart desktop entry matches risky shell/temp execution pattern.",
                    a["command"], f"Autostart audit ({a['file']})", "Medium",
                    "Persistent execution at user login.", f"Inspect {a['file']}", "Suspected",
                )
        for scope, line, risky in C.cron_jobs():
            if risky:
                add(
                    "HIGH", "Scheduled Persistence",
                    f"Unusual cron entry in {scope}",
                    "Cron command matches risky download/pipe/temp pattern.",
                    line, "Crontab inspection", "Medium",
                    "Scheduled command execution.", "Inspect crontab entry.", "Suspected",
                )
    except Exception:
        pass

    try:
        for u in (failed_units if failed_units is not None else C.boot_failed_units()):
            add(
                "MEDIUM", "Service Stability",
                f"Failed systemd unit: {u}",
                "Systemd unit entered failed state.", u, "systemctl --failed", "High",
                "A system service is not operating cleanly.", f"Run: systemctl status {u}", "Confirmed",
            )
    except Exception:
        pass

    try:
        kerr = kernel_errs if kernel_errs is not None else C.kernel_errors(allow_prompt=allow_prompt)
        if kerr:
            add(
                "LOW", "Kernel Logs",
                f"{len(kerr)} kernel error log(s) this boot",
                "Kernel logged hardware/driver error messages during current boot.",
                kerr[-1][:220], "journalctl -k -p err", "High",
                "May indicate flaky hardware, ACPI quirk, or driver issue.",
                "Inspect kernel errors in Security -> Kernel Errors.", "Confirmed",
            )
    except Exception:
        pass

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4, "UNKNOWN": 5}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    return {
        "findings": findings,
        "firewall": fw,
        "accounts": accts,
        "vulnerabilities": vulns,
        "disclaimer": (
            "SysInsight Extreme is an evidence-based configuration & behavioral auditor — "
            "it is not a replacement for dedicated antivirus/EDR tools."
        ),
    }
