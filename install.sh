#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
set -euo pipefail

APP_NAME="SysInsight Extreme"
INSTALL_DIR="/usr/local/share/sysinsight"
LIBEXEC_DIR="/usr/local/libexec"
HELPER_BIN="$LIBEXEC_DIR/sysinsight-helper"
ROOT_WRAPPER="$LIBEXEC_DIR/sysinsight-root"
POLKIT_POLICY="/usr/share/polkit-1/actions/io.github.codexrip.sysinsight.helper.policy"
POLKIT_ROOT_POLICY="/usr/share/polkit-1/actions/io.github.codexrip.sysinsight.root.policy"
LAUNCHER="/usr/local/bin/sysinsight"
DESKTOP_FILE="/usr/share/applications/sysinsight.desktop"
TARGET_USER="${SUDO_USER:-${USER:-$(id -un)}}"
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || id -gn)"
TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6)"
TARGET_HOME="${TARGET_HOME:-$HOME}"
AUTOSTART_DIR="${XDG_CONFIG_HOME:-$TARGET_HOME/.config}/autostart"
TRACKER_DESKTOP="$AUTOSTART_DIR/sysinsight-tracker.desktop"
GUI_AUTOSTART_DESKTOP="$AUTOSTART_DIR/sysinsight.desktop"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PY_MODULES=(
  "main.py"
  "ui.py"
  "collectors.py"
  "architecture.py"
  "security_audit.py"
  "smart_notify.py"
  "health_engine.py"
  "benchmarks.py"
  "diagnostic_tests.py"
  "diagnostics.py"
  "tracker.py"
  "report.py"
  "privileged_helper.py"
  "sensor_engine.py"
  "stress_lab.py"
  "insights_engine.py"
  "ui_xtreme.py"
  "hw_database.py"
  "native_bench.py"
)

log()  { printf "\033[1;34m[SysInsight]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[Warning]\033[0m %s\n" "$*"; }
err()  { printf "\033[1;31m[Error]\033[0m %s\n" "$*" >&2; }

uninstall_sysinsight() {
  local purge="${1:-false}"
  log "Uninstalling $APP_NAME..."
  pkill -f "$INSTALL_DIR/main.py --tracker" 2>/dev/null || true

  sudo rm -rf "$INSTALL_DIR"
  sudo rm -f "$HELPER_BIN" "$ROOT_WRAPPER" "$POLKIT_POLICY" "$POLKIT_ROOT_POLICY" "$LAUNCHER" "$DESKTOP_FILE"
  rm -f "$TRACKER_DESKTOP" "$GUI_AUTOSTART_DESKTOP"
  # leftovers of releases before 0.3.0 (old policy names and per-user launchers)
  sudo rm -f /usr/share/polkit-1/actions/com.sysinsight.helper.policy /usr/share/polkit-1/actions/com.sysinsight.root.policy
  rm -f "$TARGET_HOME/.local/bin/sysinsight" "$TARGET_HOME/.local/share/applications/sysinsight.desktop"

  if command -v update-desktop-database >/dev/null 2>&1; then
    sudo update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi

  log "Application binaries, helper, Polkit policy, and autostart entries removed."
  if [[ "$purge" == "true" ]]; then
    if [[ -t 0 ]]; then
      read -r -p "Permanently delete ~/.local/share/sysinsight and ~/SysInsight-Reports? [y/N]: " ans || true
      if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
        rm -rf "${XDG_DATA_HOME:-$TARGET_HOME/.local/share}/sysinsight" "$TARGET_HOME/SysInsight-Reports"
        log "User telemetry database and reports deleted."
      else
        log "Purge cancelled; user data preserved."
      fi
    else
      warn "--purge-data requires an interactive terminal confirmation; user data preserved."
    fi
  else
    log "Preserved user reports (~/SysInsight-Reports) and telemetry database (~/.local/share/sysinsight/usage.db)."
  fi
  exit 0
}

if [[ "${1:-}" == "--uninstall" ]]; then
  purge_flag="false"
  if [[ "${2:-}" == "--purge-data" ]]; then
    purge_flag="true"
  fi
  uninstall_sysinsight "$purge_flag"
fi

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  cat <<EOF
Usage: bash install.sh [--uninstall [--purge-data]]

Installs SysInsight Extreme on Zorin OS, Ubuntu, or Debian-based Linux distributions.
  --uninstall                Remove installed files, privileged helper, Polkit policy, and autostart entries
  --uninstall --purge-data   Also prompt to delete ~/.local/share/sysinsight and ~/SysInsight-Reports
EOF
  exit 0
fi

# Refuse to install side by side with the .deb package: two copies shadow each other and confuse updates.
if command -v dpkg >/dev/null 2>&1 && dpkg -s sysinsight >/dev/null 2>&1; then
  err "The 'sysinsight' .deb package is installed. Remove it first (sudo apt remove sysinsight) or keep using it; do not run both."
  exit 1
fi

# Verify OS family
if [[ -r /etc/os-release ]]; then
  . /etc/os-release
  log "Detected OS: ${PRETTY_NAME:-Linux}"
fi

if ! command -v python3 >/dev/null 2>&1; then
  err "python3 is required. Install Python 3 first."
  exit 1
fi

for mod in "${PY_MODULES[@]}" native/sibench.c; do
  if [[ ! -f "$SCRIPT_DIR/$mod" ]]; then
    err "Missing required module '$mod' in $SCRIPT_DIR"
    exit 1
  fi
done

# Install dependencies on Debian / Ubuntu / Zorin OS
if command -v apt-get >/dev/null 2>&1; then
  log "Installing core system and Python packages via apt..."
  sudo apt-get update
  CORE_PKGS=(
    python3-pyqt6
    python3-psutil
    lm-sensors
    smartmontools
    pciutils
    usbutils
    dmidecode
    xdotool
    iproute2
    nvme-cli
    libnotify-bin
    ethtool
  )
  # Install polkitd or policykit-1 depending on Ubuntu/Debian release
  if apt-cache show policykit-1 >/dev/null 2>&1; then
    CORE_PKGS+=(policykit-1)
  elif apt-cache show polkitd >/dev/null 2>&1; then
    CORE_PKGS+=(polkitd)
  fi
  sudo apt-get install -y "${CORE_PKGS[@]}" || warn "Some core packages could not be installed; continuing."

  # Optional diagnostic utilities (OpenGL/Vulkan probes, X11 access helper & fio benchmark engine)
  OPT_PKGS=(build-essential mesa-utils vulkan-tools fio x11-xserver-utils stress-ng glmark2 linux-tools-common)
  for pkg in "${OPT_PKGS[@]}"; do   # one by one: a package missing on this release must not abort the rest
    sudo apt-get install -y "$pkg" >/dev/null 2>&1 || warn "Optional package $pkg is unavailable; continuing."
  done
else
  warn "apt-get not detected; ensure PyQt6, psutil, lm-sensors, smartmontools, pciutils, usbutils, dmidecode are installed."
fi

# Verify Python imports; fall back to an isolated venv only if system packages failed
PYTHON_EXEC="/usr/bin/python3"
if ! python3 -c "import PyQt6, psutil" >/dev/null 2>&1; then
  warn "System Python lacks PyQt6 or psutil. Creating isolated fallback venv in $INSTALL_DIR/venv..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get install -y python3-venv python3-pip || true
  fi
  sudo mkdir -p "$INSTALL_DIR"
  sudo python3 -m venv "$INSTALL_DIR/venv"
  sudo "$INSTALL_DIR/venv/bin/pip" install --upgrade pip PyQt6 psutil
  PYTHON_EXEC="$INSTALL_DIR/venv/bin/python3"
fi

# Stop any running SysInsight GUI or legacy tracker processes so updated files take effect
pkill -f "sysinsight.*--tracker" 2>/dev/null || true
pkill -f "main\.py --tracker" 2>/dev/null || true

# Remove conflicting legacy launchers or user desktop overrides that shadow /usr/local/bin/sysinsight
rm -f "$TARGET_HOME/.local/bin/sysinsight" "$TARGET_HOME/.local/share/applications/sysinsight.desktop"
if [[ -f /usr/bin/sysinsight ]]; then
  sudo rm -f /usr/bin/sysinsight
fi
if command -v update-desktop-database >/dev/null 2>&1 && [[ -d "$TARGET_HOME/.local/share/applications" ]]; then
  update-desktop-database "$TARGET_HOME/.local/share/applications" >/dev/null 2>&1 || true
fi

# Install application modules
log "Installing application modules to $INSTALL_DIR..."
sudo mkdir -p "$INSTALL_DIR"
sudo chown root:root "$INSTALL_DIR"; sudo chmod 0755 "$INSTALL_DIR"
sudo rm -rf "$INSTALL_DIR/__pycache__"
for mod in "${PY_MODULES[@]}"; do
  sudo install -o root -g root -m 0644 "$SCRIPT_DIR/$mod" "$INSTALL_DIR/$mod"
done
sudo chmod 0755 "$INSTALL_DIR/main.py"
sudo install -d -o root -g root -m 0755 "$INSTALL_DIR/native"
sudo install -o root -g root -m 0644 "$SCRIPT_DIR/native/sibench.c" "$INSTALL_DIR/native/sibench.c"

# Pre-build the native benchmark engine as YOU (never as root) so the first benchmark starts instantly
if command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1; then
  log "Compiling the native benchmark engine for this CPU..."
  PYTHONPATH="$INSTALL_DIR" "$PYTHON_EXEC" -c "import native_bench; i = native_bench.ensure_binary(); print('  built with', i['flags'])" \
    || warn "Native benchmark build failed; it will retry on first use (needs: sudo apt install build-essential)."
else
  warn "No C compiler found: install build-essential to enable the native benchmark engine."
fi

# Install root-owned read-only privileged helper + Polkit action policy
log "Installing read-only privileged helper to $HELPER_BIN..."
sudo mkdir -p "$LIBEXEC_DIR"
sudo install -o root -g root -m 0755 "$SCRIPT_DIR/privileged_helper.py" "$HELPER_BIN"

log "Installing Polkit policy to $POLKIT_POLICY..."
sudo mkdir -p "$(dirname "$POLKIT_POLICY")"
sudo tee "$POLKIT_POLICY" >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="io.github.codexrip.sysinsight.helper">
    <description>Run SysInsight read-only hardware diagnostics</description>
    <message>Authentication is required to inspect SMART disk health, SMBIOS/DIMM memory tables, firewall rulesets, and kernel diagnostic logs.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$HELPER_BIN</annotate>
  </action>
</policyconfig>
EOF
sudo chmod 0644 "$POLKIT_POLICY"

# Install root-owned GUI & CLI Polkit elevation wrapper + allow_gui policy
log "Installing Polkit root elevation wrapper to $ROOT_WRAPPER..."
sudo tee "$ROOT_WRAPPER" >/dev/null <<EOF
#!$PYTHON_EXEC
import glob
import os
import pwd
import sys

if os.geteuid() != 0:
    sys.stderr.write("sysinsight-root must run as root via pkexec.\n")
    sys.exit(1)

uid_str = os.environ.get("PKEXEC_UID") or os.environ.get("SUDO_UID") or ""
pw = None
if uid_str.isdigit() and int(uid_str) > 0:
    try:
        pw = pwd.getpwuid(int(uid_str))
    except KeyError:
        pw = None

if pw is not None:
    os.environ["SYSINSIGHT_USER"] = pw.pw_name
    os.environ["SYSINSIGHT_UID"] = str(pw.pw_uid)
    os.environ["SYSINSIGHT_GID"] = str(pw.pw_gid)
    os.environ["SYSINSIGHT_USER_HOME"] = pw.pw_dir
    os.environ["SYSINSIGHT_XDG_DATA_HOME"] = os.path.join(pw.pw_dir, ".local", "share")
    rt_dir = f"/run/user/{pw.pw_uid}"
    os.environ["SYSINSIGHT_RUNTIME_DIR"] = rt_dir
    if glob.glob(os.path.join(rt_dir, "wayland-*")):
        os.environ.setdefault("SYSINSIGHT_SESSION_TYPE", "wayland")
    elif os.environ.get("DISPLAY"):
        os.environ.setdefault("SYSINSIGHT_SESSION_TYPE", "x11")
    if not os.environ.get("DISPLAY"):
        socks = sorted(glob.glob("/tmp/.X11-unix/X*"))
        if socks:
            disp_num = os.path.basename(socks[0]).lstrip("X")
            if disp_num.isdigit():
                os.environ["DISPLAY"] = f":{disp_num}"
    if os.environ.get("DISPLAY") and not os.environ.get("XAUTHORITY"):
        for xa in (
            *sorted(glob.glob(os.path.join(rt_dir, ".mutter-Xwaylandauth.*"))),
            os.path.join(rt_dir, "gdm", "Xauthority"),
            os.path.join(pw.pw_dir, ".Xauthority"),
        ):
            if os.path.exists(xa):
                os.environ["XAUTHORITY"] = xa
                break

os.environ["SYSINSIGHT_ELEVATED"] = "1"
os.environ.setdefault("NO_AT_BRIDGE", "1")
if os.environ.get("DISPLAY"):
    os.environ.setdefault("QT_QPA_PLATFORM", "xcb")

import tempfile
try:
    os.environ["XDG_RUNTIME_DIR"] = tempfile.mkdtemp(prefix="sysinsight-rt-")  # fresh, 0700, race-free
except Exception:
    pass

os.execv(sys.executable, [sys.executable, "$INSTALL_DIR/main.py", "--elevated", *sys.argv[1:]])
EOF
sudo chown root:root "$ROOT_WRAPPER"
sudo chmod 0755 "$ROOT_WRAPPER"

log "Installing root elevation Polkit policy to $POLKIT_ROOT_POLICY..."
sudo tee "$POLKIT_ROOT_POLICY" >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="io.github.codexrip.sysinsight.root">
    <description>Run SysInsight Extreme with full hardware &amp; system diagnostic privileges</description>
    <message>Authentication is required to run SysInsight Extreme with full root-level hardware, security, storage, and process management access.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$ROOT_WRAPPER</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
EOF
sudo chmod 0644 "$POLKIT_ROOT_POLICY"

# Install global launcher script (unprivileged by default; --root is an explicit opt-in)
log "Creating launcher at $LAUNCHER..."
sudo tee "$LAUNCHER" >/dev/null <<EOF
#!/usr/bin/env bash
exec "$PYTHON_EXEC" "$INSTALL_DIR/main.py" "\$@"
EOF
sudo chmod 0755 "$LAUNCHER"

# Install desktop menu launcher
log "Creating application menu entry at $DESKTOP_FILE..."
sudo mkdir -p "$(dirname "$DESKTOP_FILE")"
sudo tee "$DESKTOP_FILE" >/dev/null <<EOF
[Desktop Entry]
Type=Application
Name=SysInsight Extreme
GenericName=System Diagnostics & Hardware Monitor
Comment=Deep Linux hardware intelligence, 16-component health scoring, multi-firewall security audit, Smart Notify & benchmarking
Exec=$LAUNCHER
Icon=utilities-system-monitor
Terminal=false
Categories=System;Monitor;Utility;
Keywords=hardware;diagnostics;sensors;cpu;gpu;smart;battery;network;benchmark;security;
EOF
sudo chmod 0644 "$DESKTOP_FILE"

if command -v update-desktop-database >/dev/null 2>&1; then
  sudo update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi

# Configure background tracker autostart cleanly (idempotent overwrite, no duplicates)
mkdir -p "$AUTOSTART_DIR"
cat > "$TRACKER_DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=SysInsight Extreme Tracker
Comment=Background telemetry, sensor history, Smart Notify, and app usage tracker
Exec=$LAUNCHER --tracker
Icon=utilities-system-monitor
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
chmod 0644 "$TRACKER_DESKTOP"

# Optional dashboard autostart (only prompt when running interactively)
if [[ -t 0 ]]; then
  read -r -p "Launch SysInsight Extreme Dashboard automatically on login? [y/N]: " ans || true
  if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
    cat > "$GUI_AUTOSTART_DESKTOP" <<EOF
[Desktop Entry]
Type=Application
Name=SysInsight Extreme Dashboard
Exec=$LAUNCHER
Icon=utilities-system-monitor
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chmod 0644 "$GUI_AUTOSTART_DESKTOP"
  else
    rm -f "$GUI_AUTOSTART_DESKTOP"
  fi
fi

# Repair ownership on existing user data/reports in case an earlier root session left root-owned files
if [[ "$TARGET_USER" != "root" ]]; then
  for dir_path in "${XDG_DATA_HOME:-$TARGET_HOME/.local/share}/sysinsight" "$TARGET_HOME/SysInsight-Reports" "${XDG_CACHE_HOME:-$TARGET_HOME/.cache}/sysinsight-bench"; do
    if [[ -e "$dir_path" ]]; then
      sudo chown -R "$TARGET_USER:$TARGET_GROUP" "$dir_path" 2>/dev/null || true
    fi
  done
  sudo chown "$TARGET_USER:$TARGET_GROUP" "$TRACKER_DESKTOP" 2>/dev/null || true
fi

# Start background tracker if not already running (runs unprivileged as desktop user)
if ! pgrep -u "$TARGET_USER" -f "$INSTALL_DIR/main.py --tracker" >/dev/null 2>&1; then
  if [[ "$EUID" -eq 0 && "$TARGET_USER" != "root" ]] && command -v runuser >/dev/null 2>&1; then
    runuser -u "$TARGET_USER" -- nohup "$LAUNCHER" --tracker >/dev/null 2>&1 &
  else
    nohup "$LAUNCHER" --tracker >/dev/null 2>&1 &
  fi
  log "Started background telemetry & usage tracker."
fi

log "Installation complete! ($APP_NAME)"
log "Launch GUI:       sysinsight   (runs as you; click Unlock Root Telemetry once for SMART/DIMM data)"
log "HTML report:      sysinsight --report"
log "Customer report:  sysinsight --report --customer"
log "Health JSON:      sysinsight --health"
log "Security JSON:    sysinsight --security"
log "Uninstall:        bash install.sh --uninstall"
