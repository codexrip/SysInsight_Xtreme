# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 codexrip (SysInsight Xtreme project)
# This program comes with ABSOLUTELY NO WARRANTY; see the LICENSE file.
"""Open every page of the real GUI (offscreen) against a fake M6800 sysfs and make sure nothing raises."""
import os, time, tempfile
import fakesys

FAKE = tempfile.mkdtemp(prefix="fakesys-gui-")
fakesys.build(FAKE)
os.environ["SYSINSIGHT_SYSROOT"] = FAKE          # must be set before sensor_engine is imported

import pytest
pytest.importorskip("PyQt6")
from PyQt6.QtWidgets import QApplication


def pump(app, sec):
    t = time.time() + sec
    while time.time() < t:
        app.processEvents(); time.sleep(0.02)


def test_every_page_opens_and_new_pages_work():
    import ui, sensor_engine as SE
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(ui.QSS); ui._disp = ui._Dispatcher()
    SE.shared().set_interval(0.5); SE.shared().start()
    w = ui.MainWindow(); w.show()
    titles = [p.title for p in w.pages]
    assert {"Sensor Monitor", "Stress Lab", "Insights"} <= set(titles) and len(titles) == 26 and {'System Identity', 'Native Benchmark'} <= set(titles)
    for i, p in enumerate(w.pages):
        w.stack.setCurrentIndex(i); p.on_show(); pump(app, 0.15)
    sm = w.pages[w.page_index["Sensor Monitor"]]
    w.stack.setCurrentWidget(sm); pump(app, 1.5)
    assert len(sm.items) > 40
    sm.items["hwmon:coretemp:temp1"].setCheckState(0, ui.Qt.CheckState.Checked)
    sm.filter.setText("fan"); pump(app, 0.2)
    assert any(not g.isHidden() for g in sm.groups.values())
    sm.filter.setText("")
    ins = w.pages[w.page_index["Insights"]]; ins.diagnose(); pump(app, 4)
    assert ins.headline.text() and "Measuring" not in ins.headline.text()
    st = w.pages[w.page_index["Stress Lab"]]
    st.dur.setCurrentIndex(0); st.start(); pump(app, 0.5)
    assert st.run and st.run.state == "running"
    nb = w.pages[w.page_index["Native Benchmark"]]
    nb.suite.setCurrentIndex(3); nb.start_suite(); t_end = time.time() + 60
    while nb.run.state == "running" and time.time() < t_end: pump(app, 0.3)
    pump(app, 1.5)
    assert nb.run.state == "done" and nb.t_mem.t.rowCount() == 3 and nb.t_lat.t.rowCount() >= 8
    nb.start_stab(); pump(app, 2.5); assert nb.run.state == "running"
    w.close(); pump(app, 0.3)                                      # closeEvent must stop the run
    assert st.run.state in ("done", "aborted")
    import psutil
    assert not [c for c in psutil.Process().children(recursive=True) if "-c" in c.cmdline()]
