# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
import os, re, socket
import report as R


SAMPLE = ("<table class='kv'><tr><th>Hostname</th><td>my-laptop</td></tr><tr><th>Service Tag / Serial</th><td>ABC1234</td></tr>"
          "<tr><th>Kernel</th><td>6.8.0-44-generic</td></tr><tr><th>Wi-Fi network</th><td>HomeWifi</td></tr></table>"
          "<table><thead><tr><th>Disk</th><th>Serial</th><th>Temp</th></tr></thead><tbody>"
          "<tr><td>sda</td><td>S3Z9NB0K123456</td><td>41</td></tr><tr><td>nvme0n1</td><td>XYZ-777</td><td>38</td></tr></tbody></table>"
          "<p>iface aa:bb:cc:dd:ee:ff has 192.168.1.23 gw 10.0.0.1 fe80::1ff:fe23:4567:890a lo 127.0.0.1 ::1 CPU 2.10GHz 87/100</p>"
          "<p>/home/alice/.local/share and host my-laptop user alice</p>")


def test_redaction_masks_identifiers_but_keeps_useful_data(monkeypatch):
    monkeypatch.setattr(socket, "gethostname", lambda: "my-laptop"); monkeypatch.setenv("USER", "alice")
    out = R.redact(SAMPLE, extra=["DIMM-SER-99"])
    for secret in ("ABC1234", "HomeWifi", "S3Z9NB0K123456", "XYZ-777", "aa:bb:cc:dd:ee:ff", "192.168.1.23", "10.0.0.1",
                   "fe80::1ff", "my-laptop", "alice"):
        assert secret not in out, secret
    for keep in ("6.8.0-44-generic", "2.10GHz", "87/100", "127.0.0.1", "<td>sda</td>", "<td>41</td>", "<td>38</td>", "Kernel"):
        assert keep in out, keep


def test_extra_values_are_replaced():
    assert "DIMM-SER-99" not in R.redact("<p>module DIMM-SER-99 ok</p>", extra=["DIMM-SER-99"])


def test_real_customer_report_has_no_identifiers(tmp_path):
    path = R.generate(str(tmp_path / "c.html"), mode="customer", mask_sensitive=True)
    page = open(path).read()
    host = socket.gethostname()
    assert host not in page and not re.search(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", page, re.I)
    assert not [ip for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", page) if ip not in ("127.0.0.1", "0.0.0.0")]
    assert "SysInsight Extreme" in page and "Overall PC Health" in page            # still a useful report


def test_technical_report_is_unmasked_on_purpose(tmp_path):
    page = open(R.generate(str(tmp_path / "t.html"), mode="technical")).read()
    assert socket.gethostname() in page            # technical reports are for the owner and keep everything
