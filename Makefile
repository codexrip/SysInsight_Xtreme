# SysInsight Extreme — distro-friendly install. Honors PREFIX and DESTDIR.
#   make install PREFIX=/usr DESTDIR=/tmp/pkgroot      (what the .deb build uses)
PREFIX  ?= /usr/local
DESTDIR ?=
LIBDIR  ?= $(PREFIX)/lib/sysinsight
BINDIR  ?= $(PREFIX)/bin
SHARE   ?= $(PREFIX)/share
PY      ?= /usr/bin/python3
MODULES  = architecture.py benchmarks.py collectors.py diagnostic_tests.py diagnostics.py health_engine.py \
           hw_database.py insights_engine.py main.py version.py native_bench.py privileged_helper.py report.py \
           security_audit.py sensor_engine.py smart_notify.py stress_lab.py tracker.py ui.py ui_xtreme.py

.PHONY: install uninstall test deb
install:
	install -d -m 0755 $(DESTDIR)$(LIBDIR) $(DESTDIR)$(LIBDIR)/native $(DESTDIR)$(BINDIR)
	for m in $(MODULES); do install -m 0644 $$m $(DESTDIR)$(LIBDIR)/$$m; done
	install -m 0644 native/sibench.c $(DESTDIR)$(LIBDIR)/native/sibench.c
	install -m 0755 privileged_helper.py $(DESTDIR)$(LIBDIR)/sysinsight-helper
	sed 's|@LIBDIR@|$(LIBDIR)|g' packaging/sysinsight-root.in > $(DESTDIR)$(LIBDIR)/sysinsight-root
	chmod 0755 $(DESTDIR)$(LIBDIR)/sysinsight-root
	printf '#!/bin/sh\nexec $(PY) $(LIBDIR)/main.py "$$@"\n' > $(DESTDIR)$(BINDIR)/sysinsight
	chmod 0755 $(DESTDIR)$(BINDIR)/sysinsight
	install -d -m 0755 $(DESTDIR)$(SHARE)/polkit-1/actions $(DESTDIR)$(SHARE)/applications \
	    $(DESTDIR)$(SHARE)/icons/hicolor/scalable/apps $(DESTDIR)$(SHARE)/metainfo $(DESTDIR)$(SHARE)/man/man1 \
	    $(DESTDIR)$(SHARE)/doc/sysinsight
	for p in helper root; do sed 's|@LIBDIR@|$(LIBDIR)|g' packaging/io.github.codexrip.sysinsight.$$p.policy.in \
	    > $(DESTDIR)$(SHARE)/polkit-1/actions/io.github.codexrip.sysinsight.$$p.policy; chmod 0644 $(DESTDIR)$(SHARE)/polkit-1/actions/io.github.codexrip.sysinsight.$$p.policy; done
	install -m 0644 packaging/sysinsight.desktop $(DESTDIR)$(SHARE)/applications/sysinsight.desktop
	install -m 0644 packaging/sysinsight.svg $(DESTDIR)$(SHARE)/icons/hicolor/scalable/apps/sysinsight.svg
	install -m 0644 packaging/io.github.codexrip.SysInsightXtreme.metainfo.xml $(DESTDIR)$(SHARE)/metainfo/io.github.codexrip.SysInsightXtreme.metainfo.xml
	gzip -9n -c packaging/sysinsight.1 > $(DESTDIR)$(SHARE)/man/man1/sysinsight.1.gz
	install -m 0644 README.md SECURITY.md PRIVACY.md $(DESTDIR)$(SHARE)/doc/sysinsight/

uninstall:
	rm -rf $(DESTDIR)$(LIBDIR) $(DESTDIR)$(BINDIR)/sysinsight \
	    $(DESTDIR)$(SHARE)/polkit-1/actions/io.github.codexrip.sysinsight.helper.policy $(DESTDIR)$(SHARE)/polkit-1/actions/io.github.codexrip.sysinsight.root.policy \
	    $(DESTDIR)$(SHARE)/applications/sysinsight.desktop $(DESTDIR)$(SHARE)/icons/hicolor/scalable/apps/sysinsight.svg \
	    $(DESTDIR)$(SHARE)/metainfo/io.github.codexrip.SysInsightXtreme.metainfo.xml $(DESTDIR)$(SHARE)/man/man1/sysinsight.1.gz \
	    $(DESTDIR)$(SHARE)/doc/sysinsight

test:
	$(PY) -m pytest -q tests

deb:
	sh packaging/build-deb.sh
