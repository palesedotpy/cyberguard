import time

import pytest

import cyberguard


@pytest.fixture(scope="session")
def qapp():
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    yield app


def test_main_window_smoke(qapp, profile):
    window = cyberguard.MainWindow()
    try:
        assert window.windowTitle() == "CyberGuard"
        assert window.list.count() == 1
        assert window.list.item(0).data(cyberguard.Qt.UserRole) == "italy"
        assert window.state == "disconnected"
        assert window.btn_primary.text() == "Connect"
        assert window.dns_warning.isHidden()
    finally:
        window.tick.stop()
        window.deleteLater()


def test_connected_state_renders_duration_and_dns_warning(qapp, profile):
    window = cyberguard.MainWindow()
    try:
        window.active = "italy"
        window.session = {"country": "italy", "port": 1, "pw": "x",
                          "pid": None, "since": time.time() - 3661, "dns": False}
        window.state = "connected"
        window._dns_script = None
        window.refresh_ui()

        assert "Connected to Italy" in window.status.text()
        assert window.detail.text().startswith("01:01:01")
        assert not window.dns_warning.isHidden()
        assert window.btn_primary.text() == "Disconnect"
    finally:
        window.state = "disconnected"
        window.session = None
        window.tick.stop()
        window.deleteLater()


def test_connected_with_dns_script_hides_warning(qapp, profile):
    window = cyberguard.MainWindow()
    try:
        window.active = "italy"
        window.session = {"country": "italy", "port": 1, "pw": "x",
                          "pid": None, "since": time.time(), "dns": True}
        window.state = "connected"
        window._dns_script = "/etc/openvpn/update-resolv-conf"
        window.refresh_ui()
        assert window.dns_warning.isHidden()
    finally:
        window.state = "disconnected"
        window.session = None
        window.tick.stop()
        window.deleteLater()


def test_empty_vpn_folder(qapp, paths):
    window = cyberguard.MainWindow()
    try:
        assert window.list.count() == 0
        assert window.name.text() == "No countries yet"
        assert "Add a country folder" in window.detail.text()
    finally:
        window.tick.stop()
        window.deleteLater()


def test_version_is_exposed():
    assert cyberguard.__version__
    assert cyberguard.__version__.count(".") >= 1
