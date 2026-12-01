PREFIX ?= /usr/local
DESTDIR ?=
PYTHON ?= python3

.PHONY: run test lint build install uninstall clean

run:
	$(PYTHON) cyberguard.py

test:
	QT_QPA_PLATFORM=offscreen $(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check .

build:
	$(PYTHON) -m build

install:
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 755 cyberguard.py "$(DESTDIR)$(PREFIX)/bin/cyberguard"
	install -d "$(DESTDIR)$(PREFIX)/share/applications"
	install -m 644 packaging/cyberguard.desktop \
		"$(DESTDIR)$(PREFIX)/share/applications/cyberguard.desktop"
	install -d "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps"
	install -m 644 assets/cyberguard.svg \
		"$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/cyberguard.svg"
	@echo "Installed. Run: $(PREFIX)/bin/cyberguard"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/cyberguard"
	rm -f "$(DESTDIR)$(PREFIX)/share/applications/cyberguard.desktop"
	rm -f "$(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/cyberguard.svg"

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
