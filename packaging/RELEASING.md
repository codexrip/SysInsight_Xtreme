# Releasing (maintainer notes)

## One-time: create your signing key (on your own computer)
    gpg --quick-generate-key "SysInsight Xtreme Releases <234413594+codexrip@users.noreply.github.com>" rsa4096 sign 3y
    gpg --list-keys --keyid-format long        # note the long KEYID / fingerprint
Choose a strong passphrase. Then BACK UP the secret key and a revocation certificate, offline (USB stick, not the repo):
    gpg --export-secret-keys --armor KEYID > sysinsight-secret-KEEP-OFFLINE.asc
    gpg --gen-revoke KEYID > sysinsight-revoke-KEEP-OFFLINE.asc
Anyone holding the secret key can publish packages your users will trust. Never commit it, never upload it anywhere.
The key expires after 3 years: extend it with `gpg --edit-key KEYID` then `expire`, and republish `sysinsight.gpg`.

## Every release
1. Bump VERSION in main.py (and metainfo release entry), run `python3 -m pytest tests`.
2. `sh packaging/build-deb.sh`  → dist/sysinsight_X.Y.Z_all.deb and its sha256.
3. `python3 packaging/make_apt_repo.py --key KEYID --deb dist/sysinsight_X.Y.Z_all.deb --out docs/apt`
   (older versions already in docs/apt/pool are kept; pass only the new .deb).
4. Put the new .deb in docs/download/, refresh SHA256SUMS there (`sha256sum *.deb > SHA256SUMS`), update the file name in docs/index.html.
5. Commit, push; create a GitHub release with the .deb and SHA256SUMS attached.
6. Publish the key fingerprint (`gpg --fingerprint KEYID`) in the repo README and on docs/updates.html.
