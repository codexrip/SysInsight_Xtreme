#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Build a signed APT repository (static files) from one or more .deb packages.

Run this on YOUR computer, where your signing key lives. Needs only python3, dpkg-deb and gpg.

    python3 packaging/make_apt_repo.py --key YOURKEYID --deb dist/sysinsight_0.3.2_all.deb --out docs/apt

Result (publish the whole --out folder, e.g. through GitHub Pages):
    pool/main/s/sysinsight/*.deb        the packages (older versions are kept)
    dists/stable/{Release,InRelease,Release.gpg}   signed index
    sysinsight.gpg                      your PUBLIC key, which users install to trust the repo
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

SUITE, COMPONENT = "stable", "main"
ARCHES = ["all", "amd64", "arm64", "i386", "armhf"]          # packages are arch "all"; the others are empty indexes so apt never warns


def digests(path: Path):
    data = path.read_bytes()
    return len(data), hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()


def stanza(deb: Path, out: Path) -> str:
    ctrl = subprocess.run(["dpkg-deb", "-f", str(deb)], check=True, capture_output=True, text=True).stdout.rstrip("\n")
    size, md5, sha = digests(deb)
    return f"{ctrl}\nFilename: {deb.relative_to(out).as_posix()}\nSize: {size}\nMD5sum: {md5}\nSHA256: {sha}\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", required=True, help="GPG key id / fingerprint / e-mail used to sign")
    ap.add_argument("--deb", required=True, nargs="+", type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    for tool in ("dpkg-deb", "gpg"):
        if not shutil.which(tool):
            sys.exit(f"missing tool: {tool}")
    out = a.out.resolve()
    pool = out / "pool" / COMPONENT / "s" / "sysinsight"
    pool.mkdir(parents=True, exist_ok=True)
    for d in a.deb:
        if not d.is_file() or d.suffix != ".deb":
            sys.exit(f"not a .deb file: {d}")
        shutil.copy2(d, pool / d.name)

    base = out / "dists" / SUITE
    stanzas = [stanza(d, out) for d in sorted(pool.glob("*.deb"))]
    index_files: list[Path] = []
    for arch in ARCHES:
        folder = base / COMPONENT / f"binary-{arch}"
        folder.mkdir(parents=True, exist_ok=True)
        text = "\n".join(stanzas) if arch == "all" else ""
        (folder / "Packages").write_text(text, encoding="utf-8")
        with gzip.GzipFile(folder / "Packages.gz", "wb", mtime=0) as gz:
            gz.write(text.encode("utf-8"))
        index_files += [folder / "Packages", folder / "Packages.gz"]

    lines = [f"Origin: SysInsight Xtreme", f"Label: SysInsight Xtreme", f"Suite: {SUITE}", f"Codename: {SUITE}",
             "Date: " + time.strftime("%a, %d %b %Y %H:%M:%S UTC", time.gmtime()),
             "Architectures: " + " ".join(ARCHES), f"Components: {COMPONENT}",
             "Description: SysInsight Xtreme APT repository"]
    for name, idx in (("MD5Sum", 1), ("SHA256", 2)):
        lines.append(name + ":")
        for f in index_files:
            size, md5, sha = digests(f)
            lines.append(f" {(md5, sha)[idx - 1]} {size:>8} {f.relative_to(base).as_posix()}")
    release = base / "Release"
    release.write_text("\n".join(lines) + "\n", encoding="utf-8")

    for f in (base / "InRelease", base / "Release.gpg"):
        f.unlink(missing_ok=True)
    subprocess.run(["gpg", "--yes", "--default-key", a.key, "--clearsign", "-o", str(base / "InRelease"), str(release)], check=True)
    subprocess.run(["gpg", "--yes", "--default-key", a.key, "--armor", "--detach-sign", "-o", str(base / "Release.gpg"), str(release)], check=True)
    pub = out / "sysinsight.gpg"
    with pub.open("wb") as fh:
        subprocess.run(["gpg", "--export", a.key], check=True, stdout=fh)
    if pub.stat().st_size == 0:
        sys.exit("public key export was empty: check --key")

    # self-check: the files we just wrote must verify with the exported public key alone
    r = subprocess.run(["gpgv", "--keyring", str(pub), str(base / "Release.gpg"), str(release)], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("signature self-check FAILED:\n" + r.stderr)
    print(f"OK: {len(stanzas)} package version(s) published in {out}\nSigned by key {a.key}. Public key: {pub}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
