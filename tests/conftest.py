import os

# Qt must run headless in CI and on machines without a display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest  # noqa: E402

import cyberguard  # noqa: E402


@pytest.fixture
def paths(tmp_path, monkeypatch):
    """Point every path used by the app at a throw-away directory."""
    vpn = tmp_path / "vpn"
    vpn.mkdir()
    conf = tmp_path / "conf"

    monkeypatch.setattr(cyberguard, "VPN_DIR", vpn)
    monkeypatch.setattr(cyberguard, "CONF_DIR", conf)
    monkeypatch.setattr(cyberguard, "AUTH_FILE", conf / "auth.txt")
    monkeypatch.setattr(cyberguard, "MGMT_PW_FILE", conf / "mgmt.pw")
    monkeypatch.setattr(cyberguard, "STATE_FILE", conf / "state.json")
    monkeypatch.setattr(cyberguard, "LOG_FILE", conf / "openvpn.log")
    monkeypatch.setattr(cyberguard, "PID_FILE", conf / "openvpn.pid")
    return vpn, conf


@pytest.fixture
def profile(paths):
    """Create a minimal profile in the temporary VPN folder."""
    vpn, _ = paths
    folder = vpn / "italy"
    folder.mkdir()
    config = folder / "openvpn.ovpn"
    config.write_text(
        "client\nremote vpn.example.com 443\nproto udp\ndev tun\nauth-user-pass\n",
        encoding="utf-8",
    )
    return folder, config
