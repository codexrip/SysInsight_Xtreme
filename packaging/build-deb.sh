#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
# Reproducible .deb build:  sh packaging/build-deb.sh   ->  dist/sysinsight_<ver>_all.deb
set -eu
cd "$(dirname "$0")/.."
VER=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' version.py)
PKG=sysinsight
ROOT=$(mktemp -d)
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1796947200}   # fixed date => identical bytes on every build
make -s install PREFIX=/usr DESTDIR="$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/share/doc/$PKG"
cat > "$ROOT/DEBIAN/control" <<CTL
Package: $PKG
Version: $VER
Section: utils
Homepage: https://github.com/codexrip/SysInsight_Xtreme
Priority: optional
Architecture: all
Maintainer: codexrip <234413594+codexrip@users.noreply.github.com>
Depends: python3 (>= 3.10), python3-pyqt6, python3-psutil, pkexec | policykit-1
Recommends: build-essential, dmidecode, smartmontools, nvme-cli, lm-sensors, pciutils, usbutils, iproute2, stress-ng
Suggests: fio, glmark2, mesa-utils, vulkan-tools
Description: Linux hardware diagnostics, sensors and stability testing
 Local-only hardware health, sensor monitor, native benchmark and
 verifying stability test. Runs unprivileged; root data is read through a
 small allowlisted read-only helper. No telemetry.
CTL
cat > "$ROOT/DEBIAN/postinst" <<'PST'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  python3 -m compileall -q /usr/lib/sysinsight >/dev/null 2>&1 || true
  if [ -e /usr/local/bin/sysinsight ] || [ -d /usr/local/share/sysinsight ]; then
    echo "WARNING: an OLD copy of SysInsight (installed with install.sh) is still in /usr/local."
    echo "It is started instead of this package. Remove it with:"
    echo "  sudo rm -rf /usr/local/share/sysinsight; sudo rm -f /usr/local/bin/sysinsight /usr/local/libexec/sysinsight-helper /usr/local/libexec/sysinsight-root"
  fi
fi
exit 0
PST
cat > "$ROOT/DEBIAN/postrm" <<'PRM'
#!/bin/sh
set -e
if [ "$1" = purge ] || [ "$1" = remove ]; then rm -rf /usr/lib/sysinsight/__pycache__; fi
exit 0
PRM
chmod 0755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/postrm"
cat > "$ROOT/usr/share/doc/$PKG/copyright" <<'CPY'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: sysinsight
Source: https://github.com/codexrip/SysInsight_Xtreme

Files: *
Copyright: 2026 codexrip
License: GPL-3+

License: GPL-3+
 This program is free software: you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation, either version 3 of the License, or
 (at your option) any later version.
 .
 On Debian systems, the full text of the GNU General Public License
 version 3 can be found in /usr/share/common-licenses/GPL-3.
CPY
chmod 0755 "$ROOT"
find "$ROOT" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
mkdir -p dist
dpkg-deb --root-owner-group -Zxz -b "$ROOT" "dist/${PKG}_${VER}_all.deb"
rm -rf "$ROOT"
sha256sum "dist/${PKG}_${VER}_all.deb"
