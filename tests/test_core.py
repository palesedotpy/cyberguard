import json
import os
import socket
import stat
import threading
import time
from pathlib import Path

import pytest

import cyberguard


def test_flag_for_known_and_unknown_countries():
    assert cyberguard.flag_for("italy") == "\U0001F1EE\U0001F1F9"
    assert cyberguard.flag_for("south_korea") == "\U0001F1F0\U0001F1F7"
    assert cyberguard.flag_for("de") == "\U0001F1E9\U0001F1EA"
    assert cyberguard.flag_for("atlantis") == "\U0001F310"


def test_pretty_name():
    assert cyberguard.pretty("south_korea") == "South Korea"
    assert cyberguard.pretty("united-kingdom") == "United Kingdom"


@pytest.mark.parametrize("name, ok", [
    ("italy", True),
    ("south korea", True),
    ("my_profile-1", True),
    ("", False),
    (".", False),
    ("..", False),
    ("../etc", False),
    ("a/b", False),
    ("a\\b", False),
    ("bad\nname", False),
    ("x" * 129, False),
])
def test_safe_country_name(name, ok):
    assert cyberguard.safe_country_name(name) is ok


def test_format_duration():
    assert cyberguard.format_duration(0) == "00:00:00"
    assert cyberguard.format_duration(61) == "00:01:01"
    assert cyberguard.format_duration(90061) == "1d 01:01:01"


def test_find_config_prefers_openvpn_ovpn(tmp_path):
    (tmp_path / "a.ovpn").write_text("a")
    (tmp_path / "openvpn.ovpn").write_text("b")
    assert cyberguard.find_config(tmp_path) == tmp_path / "openvpn.ovpn"


def test_find_config_falls_back_to_conf(tmp_path):
    (tmp_path / "profile.conf").write_text("x")
    assert cyberguard.find_config(tmp_path) == tmp_path / "profile.conf"
    assert cyberguard.find_config(tmp_path / "missing") is None


def test_needs_credentials(tmp_path):
    bare = tmp_path / "bare.ovpn"
    bare.write_text("client\nauth-user-pass\nremote x 443\n")
    with_file = tmp_path / "file.ovpn"
    with_file.write_text("client\nauth-user-pass /tmp/creds\nremote x 443\n")
    assert cyberguard.needs_credentials(bare) is True
    assert cyberguard.needs_credentials(with_file) is False


def test_config_script_directives(tmp_path):
    config = tmp_path / "openvpn.ovpn"
    config.write_text(
        "# up /bin/evil\n"
        "; plugin evil.so\n"
        "client\n"
        "script-security 2\n"
        "up /etc/openvpn/update-resolv-conf\n"
        "plugin /usr/lib/evil.so\n"
        "remote vpn.example.com 443\n",
        encoding="utf-8",
    )
    assert cyberguard.config_script_directives(config) == ["plugin", "up"]


def test_dns_script_for_profile_does_not_override_hooks():
    assert cyberguard.dns_script_for_profile([], "/x") == "/x"
    assert cyberguard.dns_script_for_profile(["plugin"], "/x") == "/x"
    assert cyberguard.dns_script_for_profile(["up"], "/x") is None
    assert cyberguard.dns_script_for_profile(["down"], "/x") is None


def test_write_private_is_atomic_and_private(paths):
    _, conf = paths
    target = conf / "secret.txt"
    cyberguard.write_private(target, "hello\n")
    assert target.read_text() == "hello\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(conf.stat().st_mode) == 0o700
    assert not list(conf.glob(".*.tmp"))


def test_read_credentials_roundtrip_and_permission_fix(paths):
    _, conf = paths
    cyberguard.write_private(cyberguard.AUTH_FILE, "user\npass\n")
    assert cyberguard.read_credentials() == ("user", "pass")
    os.chmod(cyberguard.AUTH_FILE, 0o644)
    cyberguard.read_credentials()
    assert stat.S_IMODE(cyberguard.AUTH_FILE.stat().st_mode) == 0o600


def test_harden_profile_and_keys(paths):
    vpn, _ = paths
    folder = vpn / "italy"
    folder.mkdir()
    key = folder / "client.key"
    cert = folder / "ca.crt"
    key.write_text("key")
    cert.write_text("cert")
    os.chmod(folder, 0o755)
    os.chmod(key, 0o644)
    os.chmod(cert, 0o644)

    assert cyberguard.harden_private_keys(folder) == 1
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(cert.stat().st_mode) == 0o644

    script = folder / "up.sh"
    script.write_text("#!/bin/sh\n")
    os.chmod(script, 0o755)

    cyberguard.harden_profile(folder)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(cert.stat().st_mode) == 0o600
    assert stat.S_IMODE(script.stat().st_mode) == 0o700


def test_pid_is_openvpn_checks_argv0(monkeypatch):
    def fake_read_bytes(self):
        pid = self.parent.name
        if pid == "111":
            return b"/usr/sbin/openvpn\0--config\0x.ovpn\0"
        if pid == "222":
            return b"python3\0script.py\0openvpn\0"
        raise FileNotFoundError(self)

    monkeypatch.setattr(Path, "read_bytes", fake_read_bytes)
    assert cyberguard.pid_is_openvpn(111) is True
    assert cyberguard.pid_is_openvpn(222) is False
    assert cyberguard.pid_is_openvpn("not-a-pid") is False
    assert cyberguard.pid_is_openvpn(None) is False


def test_load_state_valid_and_invalid(paths):
    _, conf = paths
    cyberguard.write_private(cyberguard.STATE_FILE, json.dumps({
        "country": "italy", "port": 1234, "pw": "secret",
        "pid": 42, "since": 100.0, "started": 99.0, "dns": True,
    }))
    state = cyberguard.load_state()
    assert state["country"] == "italy"
    assert state["port"] == 1234
    assert state["pid"] == 42
    assert state["dns"] is True

    cyberguard.write_private(cyberguard.STATE_FILE, "{not json")
    assert cyberguard.load_state() is None

    cyberguard.write_private(cyberguard.STATE_FILE, json.dumps({
        "country": "../etc", "port": 1234, "pw": "secret",
    }))
    assert cyberguard.load_state() is None

    cyberguard.write_private(cyberguard.STATE_FILE, json.dumps({
        "country": "italy", "port": 99999, "pw": "secret",
    }))
    assert cyberguard.load_state() is None


def test_discard_session_files(paths):
    _, conf = paths
    for path in (cyberguard.STATE_FILE, cyberguard.MGMT_PW_FILE, cyberguard.PID_FILE):
        cyberguard.write_private(path, "x")
    cyberguard.discard_session_files()
    assert not any(p.exists() for p in
                   (cyberguard.STATE_FILE, cyberguard.MGMT_PW_FILE, cyberguard.PID_FILE))


def test_detect_dns_script_override(tmp_path, monkeypatch):
    script = tmp_path / "update-dns.sh"
    script.write_text("#!/bin/sh\n")
    monkeypatch.setenv("CYBERGUARD_DNS_SCRIPT", str(script))
    assert cyberguard.detect_dns_script() == str(script)
    monkeypatch.setenv("CYBERGUARD_DNS_SCRIPT", str(tmp_path / "missing"))
    assert cyberguard.detect_dns_script() is None


def test_mgmt_command_roundtrip():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.sendall(b">INFO:OpenVPN Management Interface\nPASSWORD:")
            assert conn.recv(1024).strip() == b"secret"
            conn.sendall(b"SUCCESS: password\n")
            assert conn.recv(1024).strip() == b"pid"
            conn.sendall(b"pid=1234\nSUCCESS: pid=1234\n")
        server.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    reply = cyberguard.mgmt_command(port, "secret", "pid")
    thread.join(timeout=2)
    assert "pid=1234" in reply


def test_mgmt_command_timeout():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        with pytest.raises(OSError):
            cyberguard.mgmt_command(port, "secret", "pid", timeout=0.2)
    finally:
        server.close()


def test_get_openvpn_version_returns_string():
    assert isinstance(cyberguard.get_openvpn_version(), str)


def test_state_roundtrip_uses_private_file(paths):
    _, _ = paths
    state = {"country": "italy", "port": 5, "pw": "p", "pid": None,
             "since": None, "started": time.time(), "dns": False}
    cyberguard.write_private(cyberguard.STATE_FILE, json.dumps(state))
    loaded = cyberguard.load_state()
    assert loaded["country"] == "italy"
    assert loaded["pid"] is None
    assert stat.S_IMODE(cyberguard.STATE_FILE.stat().st_mode) == 0o600
