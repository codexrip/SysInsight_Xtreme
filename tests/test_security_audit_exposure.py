# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
import security_audit as SA


def _ports():
    return [
        {"proto": "TCP", "address": "0.0.0.0", "port": 27017, "pid": None, "process": "(other user - unlock root to see)", "exposed": True},
        {"proto": "TCP", "address": "::", "port": 27017, "pid": None, "process": "(other user - unlock root to see)", "exposed": True},
        {"proto": "TCP", "address": "127.0.0.1", "port": 631, "pid": 1, "process": "cupsd", "exposed": False},
    ]


def test_exposed_scan_never_crashes_and_dedupes_ipv4_ipv6():
    r = SA.run_security_audit(ports=_ports())
    f = r["findings"]
    assert not [x for x in f if x["title"] == "Listening socket scan partial"]
    mongo = [x for x in f if "MongoDB" in x["title"]]
    assert len(mongo) == 1
    assert "0.0.0.0" in mongo[0]["detail"] and "::" in mongo[0]["detail"]
    assert "(other user" not in mongo[0]["action"]          # no placeholder text inside advice
    assert any("network-reachable TCP service" in x["title"] for x in f)
