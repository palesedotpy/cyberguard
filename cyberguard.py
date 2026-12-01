#!/usr/bin/env python3
"""CyberGuard - a small OpenVPN client with one profile folder per country.

Every sub-folder of VPN_DIR (default ~/Documents/vpn) is a "country", e.g.

    ~/Documents/vpn/italy/openvpn.ovpn  (+ ca.crt, client.crt, client.key)

OpenVPN needs root, so it is started through pkexec (you get the usual
system password prompt) and runs as a daemon. A password-protected local
management interface is used to stop it again, so disconnecting needs no
second prompt, and the VPN can optionally stay up after the app is closed.

CyberGuard is only a front-end: it does not provide a VPN service. You need
your own OpenVPN profiles (from your employer, your VPN provider, or a server
you run yourself).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from typing import Optional

try:
    from PySide6.QtCore import (
        QFile,
        QFileSystemWatcher,
        QProcess,
        QSize,
        Qt,
        QThread,
        QTimer,
        QUrl,
        Signal,
    )
    from PySide6.QtGui import (
        QAction,
        QDesktopServices,
        QFont,
        QIcon,
        QKeySequence,
        QPainter,
        QPixmap,
        QShortcut,
    )
    from PySide6.QtWidgets import (
        QApplication,
        QCheckBox,
        QDialog,
        QDialogButtonBox,
        QFileDialog,
        QFormLayout,
        QHBoxLayout,
        QInputDialog,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMessageBox,
        QPlainTextEdit,
        QPushButton,
        QVBoxLayout,
        QWidget,
    )
except ImportError:
    _msg = ("CyberGuard needs PySide6. Install it with:\n"
            "    sudo apt install python3-pyside6.qtwidgets\n"
            "or:\n"
            "    python3 -m pip install PySide6")
    print(_msg, file=sys.stderr)
    if shutil.which("notify-send"):  # started from the app menu: no terminal to print to
        os.system(f"notify-send -i network-vpn CyberGuard {shlex.quote(_msg)}")
    sys.exit(1)

APP_NAME = "CyberGuard"
__version__ = "1.1.0"

# ------------------------------------------------------------------ paths
def _env_path(name: str, default: Path) -> Path:
    return Path(os.environ.get(name, str(default))).expanduser()


VPN_DIR = _env_path("CYBERGUARD_VPN_DIR", Path.home() / "Documents" / "vpn")
CONF_DIR = _env_path(
    "CYBERGUARD_CONF_DIR",
    Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "cyberguard",
)
AUTH_FILE = CONF_DIR / "auth.txt"       # username\npassword (mode 600)
MGMT_PW_FILE = CONF_DIR / "mgmt.pw"     # management-interface password (mode 600)
STATE_FILE = CONF_DIR / "state.json"    # running session, to re-attach after restart
LOG_FILE = CONF_DIR / "openvpn.log"
PID_FILE = CONF_DIR / "openvpn.pid"     # written by OpenVPN itself (--writepid)


def configure_paths(vpn_dir: Optional[Path] = None, conf_dir: Optional[Path] = None) -> None:
    """Change the profile and config folders (used by --vpn-dir/--conf-dir)."""
    global VPN_DIR, CONF_DIR, AUTH_FILE, MGMT_PW_FILE, STATE_FILE, LOG_FILE, PID_FILE
    if vpn_dir is not None:
        VPN_DIR = Path(vpn_dir).expanduser()
    if conf_dir is not None:
        CONF_DIR = Path(conf_dir).expanduser()
    AUTH_FILE = CONF_DIR / "auth.txt"
    MGMT_PW_FILE = CONF_DIR / "mgmt.pw"
    STATE_FILE = CONF_DIR / "state.json"
    LOG_FILE = CONF_DIR / "openvpn.log"
    PID_FILE = CONF_DIR / "openvpn.pid"


def _resolve_openvpn() -> str:
    candidate = (os.environ.get("CYBERGUARD_OPENVPN")
                 or shutil.which("openvpn")
                 or "/usr/sbin/openvpn")
    return shutil.which(candidate) or candidate


OPENVPN = _resolve_openvpn()

# OpenVPN profiles that ask for credentials prompt through the app.
# Directives that can run arbitrary code as root (we warn before using them).
SCRIPT_DIRECTIVES = {
    "up", "down", "route-up", "route-pre-down", "ipchange",
    "tls-verify", "client-connect", "client-disconnect",
    "learn-address", "auth-user-pass-verify", "plugin",
}

# DNS update scripts we know how to drive.  OpenVPN is started as root, so the
# script has to exist and its helper tool must be installed.
DNS_SCRIPTS = (
    ("/etc/openvpn/update-resolv-conf", "/sbin/resolvconf"),
    ("/etc/openvpn/update-systemd-resolved", "/usr/bin/resolvectl"),
    ("/usr/share/openvpn/update-systemd-resolved", "/usr/bin/resolvectl"),
)

COUNTRY_CODES = {
    "albania": "AL", "argentina": "AR", "australia": "AU", "austria": "AT",
    "belgium": "BE", "brazil": "BR", "bulgaria": "BG", "canada": "CA",
    "chile": "CL", "china": "CN", "colombia": "CO", "croatia": "HR",
    "cyprus": "CY", "czech republic": "CZ", "czechia": "CZ", "denmark": "DK",
    "estonia": "EE", "finland": "FI", "france": "FR", "germany": "DE",
    "greece": "GR", "hong kong": "HK", "hungary": "HU", "iceland": "IS",
    "india": "IN", "indonesia": "ID", "ireland": "IE", "israel": "IL",
    "italy": "IT", "japan": "JP", "latvia": "LV", "lithuania": "LT",
    "luxembourg": "LU", "malaysia": "MY", "malta": "MT", "mexico": "MX",
    "moldova": "MD", "netherlands": "NL", "new zealand": "NZ", "norway": "NO",
    "poland": "PL", "portugal": "PT", "romania": "RO", "serbia": "RS",
    "singapore": "SG", "slovakia": "SK", "slovenia": "SI", "south africa": "ZA",
    "south korea": "KR", "spain": "ES", "sweden": "SE", "switzerland": "CH",
    "taiwan": "TW", "thailand": "TH", "turkey": "TR", "ukraine": "UA",
    "united kingdom": "GB", "uk": "GB", "united states": "US", "usa": "US",
    "us": "US", "vietnam": "VN",
}


# ---------------------------------------------------------------- helpers
def flag_for(name: str) -> str:
    key = re.sub(r"[_\-]+", " ", name).strip().lower()
    code = COUNTRY_CODES.get(key)
    if not code and len(key) == 2 and key.isalpha():
        code = key.upper()
    if not code:
        return "\U0001F310"  # globe
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


_FLAG_CACHE = {}


def flag_pixmap(name: str, size: int) -> QPixmap:
    """Draw the flag emoji at the emoji font's native size, then scale it.
    (Colour emoji fonts are bitmaps and often refuse to scale as text.)"""
    key = (name, size)
    if key not in _FLAG_CACHE:
        big = QPixmap(136, 136)
        big.fill(Qt.transparent)
        p = QPainter(big)
        f = QFont()
        f.setFamilies(["Noto Color Emoji", "Twemoji", "Apple Color Emoji"])
        f.setPixelSize(109)
        p.setFont(f)
        p.drawText(big.rect(), Qt.AlignCenter, flag_for(name))
        p.end()
        _FLAG_CACHE[key] = big.scaled(size, size, Qt.KeepAspectRatio,
                                      Qt.SmoothTransformation)
    return _FLAG_CACHE[key]


def pretty(name: str) -> str:
    return re.sub(r"[_\-]+", " ", name).strip().title()


def safe_country_name(name: str) -> bool:
    """Reject names that could escape the profiles folder or break the UI."""
    if not name or name in (".", ".."):
        return False
    if len(name) > 128:
        return False
    return re.fullmatch(r"[^\x00-\x1f/\\]+", name) is not None


def format_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def find_config(folder: Path) -> Optional[Path]:
    """Return the profile OpenVPN should use, preferring openvpn.ovpn."""
    preferred = folder / "openvpn.ovpn"
    if preferred.is_file():
        return preferred
    for pattern in ("*.ovpn", "*.conf"):
        files = sorted(folder.glob(pattern))
        if files:
            return files[0]
    return None


def ensure_vpn_dir() -> None:
    """Create the profiles folder, keeping it private (it contains keys)."""
    VPN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(VPN_DIR, 0o700)
    except OSError:
        pass


def list_countries() -> list[Path]:
    ensure_vpn_dir()
    return sorted(
        (d for d in VPN_DIR.iterdir() if d.is_dir() and not d.name.startswith(".")),
        key=lambda d: d.name.lower(),
    )


def needs_credentials(config: Path) -> bool:
    """True if the config has a bare `auth-user-pass` (asks for user/password)."""
    try:
        text = config.read_text(errors="replace")
    except OSError:
        return False
    return re.search(r"^\s*auth-user-pass\s*$", text, re.MULTILINE) is not None


def dns_script_for_profile(hooks: Iterable[str], script: Optional[str]) -> Optional[str]:
    """Do not override a profile's own up/down hooks with our DNS script."""
    if script and {"up", "down"} & set(hooks):
        return None
    return script


def config_script_directives(config: Path) -> list[str]:
    """List profile directives that can run code/plugins as root.

    OpenVPN runs as root here, so a profile supplied by an untrusted party
    could otherwise execute arbitrary commands after the pkexec prompt.
    """
    found: set[str] = set()
    try:
        lines = config.read_text(errors="replace").splitlines()
    except OSError:
        return []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        name = line.split(None, 1)[0].lower()
        if name in SCRIPT_DIRECTIVES:
            found.add(name)
    return sorted(found)


def write_private(path: Path, text: str) -> None:
    """Atomically write a user-private file (mode 600) inside CONF_DIR."""
    CONF_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(CONF_DIR, 0o700)
    except OSError:
        pass

    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def read_credentials() -> tuple[str, str]:
    try:
        if stat.S_IMODE(AUTH_FILE.stat().st_mode) & 0o077:
            os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass
    try:
        lines = AUTH_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ("", "")
    if len(lines) < 2:
        return ("", "")
    return (lines[0].rstrip("\r"), lines[1].rstrip("\r"))


def harden_profile(folder: Path) -> int:
    """Make a copied profile private: directories 700, files 600."""
    changed = 0
    try:
        if stat.S_IMODE(folder.stat().st_mode) != 0o700:
            os.chmod(folder, 0o700)
            changed += 1
    except OSError:
        pass

    for root, dirs, files in os.walk(folder, followlinks=False):
        for name in dirs:
            p = Path(root) / name
            if p.is_symlink():
                continue
            try:
                if stat.S_IMODE(p.stat().st_mode) != 0o700:
                    os.chmod(p, 0o700)
                    changed += 1
            except OSError:
                pass
        for name in files:
            p = Path(root) / name
            if p.is_symlink():
                continue
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
                # Keep scripts executable; everything else is user-only.
                target = 0o700 if mode & 0o111 else 0o600
                if mode != target:
                    os.chmod(p, target)
                    changed += 1
            except OSError:
                pass
    return changed


def harden_private_keys(folder: Path) -> int:
    """Make private-key-looking files unreadable by other users."""
    changed = 0
    for pattern in ("*.key", "*.pem", "*.p12", "*.pfx"):
        for p in folder.rglob(pattern):
            if p.is_symlink() or not p.is_file():
                continue
            try:
                if stat.S_IMODE(p.stat().st_mode) & 0o077:
                    os.chmod(p, 0o600)
                    changed += 1
            except OSError:
                pass
    return changed


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pid_is_openvpn(pid: object) -> bool:
    """True only if /proc/<pid> is actually an openvpn process.

    Checking argv[0] (not the whole command line) avoids false positives for
    unrelated processes that merely mention "openvpn" in their arguments.
    """
    try:
        pid = int(pid)  # type: ignore[arg-type]
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except (OSError, ValueError, TypeError):
        return False
    if not cmdline:
        return False
    argv0 = cmdline.split(b"\0", 1)[0]
    return os.path.basename(argv0) == b"openvpn"


def read_pid_file() -> Optional[int]:
    try:
        text = PID_FILE.read_text(encoding="utf-8").strip()
        pid = int(text.split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return pid if pid > 0 else None


def other_openvpn_pids(exclude: Optional[Iterable[int]] = None) -> list[int]:
    """OpenVPN processes not started by this app (e.g. a manual `sudo openvpn`)."""
    excluded = set(exclude or ())
    pids: list[int] = []
    try:
        entries = Path("/proc").iterdir()
    except OSError:
        return pids
    for proc in entries:
        if not proc.name.isdigit():
            continue
        pid = int(proc.name)
        if pid in excluded:
            continue
        try:
            argv0 = (proc / "cmdline").read_bytes().split(b"\0", 1)[0]
        except OSError:
            continue
        if os.path.basename(argv0) == b"openvpn":
            pids.append(pid)
    return pids


def detect_dns_script() -> Optional[str]:
    """Return an up/down DNS script we can hand to OpenVPN, if one is installed."""
    override = os.environ.get("CYBERGUARD_DNS_SCRIPT")
    if override:
        p = Path(override).expanduser()
        return str(p) if p.is_file() else None
    for script, tool in DNS_SCRIPTS:
        if os.path.isfile(script) and (os.path.exists(tool) or shutil.which(Path(tool).name)):
            return script
    return None


@lru_cache(maxsize=1)
def get_openvpn_version() -> str:
    try:
        result = subprocess.run(
            [OPENVPN, "--version"], capture_output=True, text=True,
            timeout=2, check=False,
        )
        output = (result.stdout or result.stderr or "").strip()
        return output.splitlines()[0] if output else ""
    except (OSError, subprocess.SubprocessError, IndexError):
        return ""


def load_state() -> Optional[dict]:
    """Read and validate the state file left by a previous session."""
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    country = data.get("country")
    password = data.get("pw")
    if not isinstance(country, str) or not safe_country_name(country):
        return None
    if not isinstance(password, str) or not password:
        return None
    try:
        port = int(data.get("port"))
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None

    pid = data.get("pid")
    try:
        pid = int(pid) if pid is not None else None
    except (TypeError, ValueError):
        pid = None
    since = data.get("since")
    try:
        since = float(since) if since is not None else None
    except (TypeError, ValueError):
        since = None

    return {
        "country": country,
        "port": port,
        "pw": password,
        "pid": pid,
        "since": since,
        "started": data.get("started"),
        "dns": bool(data.get("dns")),
    }


def discard_session_files() -> None:
    for path in (STATE_FILE, MGMT_PW_FILE, PID_FILE):
        try:
            path.unlink()
        except OSError:
            pass


def mgmt_command(port: int, password: str, command: str,
                 until: tuple[bytes, ...] = (b"SUCCESS:", b"ERROR:"),
                 timeout: float = 3.0) -> str:
    """Send one command to the OpenVPN management interface and return the reply."""
    def recv_until(sock, tokens, buf=b""):
        deadline = time.monotonic() + timeout
        while not any(t in buf for t in tokens):
            if time.monotonic() > deadline:
                raise TimeoutError("management interface timed out")
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("management interface closed")
            buf += chunk
        return buf

    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        recv_until(s, [b"PASSWORD:"])
        s.sendall(password.encode() + b"\n")
        recv_until(s, [b"SUCCESS: password"])
        s.sendall(command.encode() + b"\n")
        return recv_until(s, list(until)).decode(errors="replace")


class MgmtCommandThread(QThread):
    """Run a management command off the GUI thread (disconnect can block)."""

    succeeded = Signal(str)
    failed = Signal(str)

    def __init__(self, port: int, password: str, command: str,
                 timeout: float = 3.0, parent=None):
        super().__init__(parent)
        self.port = port
        self.password = password
        self.command = command
        self.timeout = timeout

    def run(self) -> None:
        try:
            reply = mgmt_command(self.port, self.password, self.command,
                                 timeout=self.timeout)
            self.succeeded.emit(reply)
        except OSError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # noqa: BLE001 - a worker must never crash the app
            self.failed.emit(f"{type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- dialogs
class CredentialsDialog(QDialog):
    def __init__(self, parent=None, reason=""):
        super().__init__(parent)
        self.setWindowTitle("VPN credentials")
        user, pw = read_credentials()
        self.user = QLineEdit(user)
        self.pw = QLineEdit(pw)
        self.pw.setEchoMode(QLineEdit.Password)
        self.pw.setToolTip("The password is stored in plain text, readable only by you.")
        show = QCheckBox("Show password")
        show.toggled.connect(lambda on: self.pw.setEchoMode(
            QLineEdit.Normal if on else QLineEdit.Password))

        form = QFormLayout()
        form.addRow("Username", self.user)
        form.addRow("Password", self.pw)
        form.addRow("", show)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.save)
        buttons.rejected.connect(self.reject)

        lay = QVBoxLayout(self)
        if reason:
            lbl = QLabel(reason)
            lbl.setWordWrap(True)
            lay.addWidget(lbl)
        lay.addLayout(form)
        note = QLabel(f"Stored in {AUTH_FILE} (readable only by you).")
        note.setObjectName("muted")
        lay.addWidget(note)
        lay.addWidget(buttons)
        self.resize(400, 0)

    def save(self):
        if not self.user.text().strip() or not self.pw.text():
            QMessageBox.warning(self, APP_NAME, "Username and password are required.")
            return
        try:
            write_private(AUTH_FILE, f"{self.user.text().strip()}\n{self.pw.text()}\n")
        except OSError as exc:
            QMessageBox.critical(self, APP_NAME, f"Could not save credentials:\n{exc}")
            return
        self.accept()


# ---------------------------------------------------------------- main window
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(app_icon())
        self.resize(780, 500)

        self.proc = None          # QProcess running pkexec/openvpn
        self.state = "disconnected"  # connecting | connected | reconnecting | disconnecting
        self.active = None        # country (folder name) of the running session
        self.session = None       # {"country", "port", "pid", "since", "dns", ...}
        self.pending = None       # country to connect after the current disconnect
        self.last_error = ""
        self._buf = ""
        self._log_pos = 0
        self._pid_probe_at = 0.0
        self.progress = ""
        self._disconnect_deadline: Optional[float] = None
        self._worker: Optional[MgmtCommandThread] = None
        self._workers: set[MgmtCommandThread] = set()
        self._cancelled = False
        self._kill_on_pid = False
        self._dns_script: Optional[str] = None

        self._build_ui()
        self.reload_countries()

        self.watcher = QFileSystemWatcher([str(VPN_DIR)], self)
        self.watcher.directoryChanged.connect(lambda _: self.reload_countries())

        self.tick = QTimer(self, interval=500)
        self.tick.timeout.connect(self._on_tick)
        self.tick.start()
        self._reattach()
        self.refresh_ui()

    # ---------- UI
    def _build_ui(self):
        self._shortcuts = []
        root = QWidget()
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(14, 14, 14, 14)
        outer.setSpacing(14)

        self._build_menu()

        # left: country list
        left = QVBoxLayout()
        title = QLabel("Countries")
        title.setObjectName("section")
        left.addWidget(title)
        self.list = QListWidget()
        self.list.setMinimumWidth(220)
        self.list.setIconSize(QSize(26, 26))
        self.list.setToolTip("Double-click a country to connect or disconnect.")
        self.list.setAccessibleName("VPN countries")
        self.list.currentItemChanged.connect(lambda *_: self.refresh_ui())
        self.list.itemDoubleClicked.connect(lambda _: self.on_primary())
        left.addWidget(self.list, 1)
        row = QHBoxLayout()
        self.btn_add = QPushButton("+ Add")
        self.btn_add.setToolTip("Copy a folder containing an .ovpn file into the VPN folder.")
        self.btn_add.clicked.connect(self.add_country)
        self.btn_remove = QPushButton("− Remove")
        self.btn_remove.setToolTip("Move the selected country folder to the trash.")
        self.btn_remove.clicked.connect(self.remove_country)
        row.addWidget(self.btn_add)
        row.addWidget(self.btn_remove)
        left.addLayout(row)
        outer.addLayout(left)

        # right: status + actions
        right = QVBoxLayout()
        right.setSpacing(8)
        self.flag = QLabel()
        self.flag.setAlignment(Qt.AlignCenter)
        self.flag.setMinimumHeight(80)
        self.name = QLabel()
        self.name.setAlignment(Qt.AlignCenter)
        self.name.setObjectName("country")
        self.status = QLabel()
        self.status.setAlignment(Qt.AlignCenter)
        self.status.setObjectName("status")
        self.detail = QLabel()
        self.detail.setAlignment(Qt.AlignCenter)
        self.detail.setObjectName("muted")
        self.detail.setWordWrap(True)
        self.dns_warning = QLabel()
        self.dns_warning.setObjectName("warning")
        self.dns_warning.setAlignment(Qt.AlignCenter)
        self.dns_warning.setWordWrap(True)
        self.dns_warning.hide()
        self.btn_primary = QPushButton("Connect")
        self.btn_primary.setObjectName("primary")
        self.btn_primary.setMinimumHeight(44)
        self.btn_primary.setToolTip("Connect to the selected country (Ctrl+Enter).")
        self.btn_primary.clicked.connect(self.on_primary)

        tools = QHBoxLayout()
        b_creds = QPushButton("Credentials…")
        b_creds.setToolTip("Edit the username/password used by auth-user-pass profiles.")
        b_creds.clicked.connect(lambda: CredentialsDialog(self).exec())
        b_folder = QPushButton("VPN folder")
        b_folder.setToolTip(f"Open {VPN_DIR}")
        b_folder.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(VPN_DIR))))
        self.b_log = QPushButton("Show log")
        self.b_log.setCheckable(True)
        self.b_log.toggled.connect(self._toggle_log)
        self.b_copy = QPushButton("Copy log")
        self.b_copy.setToolTip("Copy the OpenVPN log to the clipboard.")
        self.b_copy.clicked.connect(self.copy_log)
        for b in (b_creds, b_folder, self.b_log, self.b_copy):
            tools.addWidget(b)

        self.log = QPlainTextEdit(readOnly=True)
        self.log.setMaximumBlockCount(4000)
        self.log.setFont(QFont("monospace", 9))
        self.log.hide()

        right.addStretch(1)
        right.addWidget(self.flag)
        right.addWidget(self.name)
        right.addWidget(self.status)
        right.addWidget(self.detail)
        right.addWidget(self.dns_warning)
        right.addSpacing(10)
        right.addWidget(self.btn_primary)
        right.addStretch(1)
        right.addLayout(tools)
        right.addWidget(self.log, 2)
        outer.addLayout(right, 1)

        for key, slot in (("F5", self.reload_countries),
                          ("Ctrl+Return", self.on_primary)):
            shortcut = QShortcut(QKeySequence(key), self)
            shortcut.activated.connect(slot)
            self._shortcuts.append(shortcut)

    def _build_menu(self):
        file_menu = self.menuBar().addMenu("&File")
        quit_action = QAction("&Quit", self)
        quit_action.setShortcut(QKeySequence.Quit)
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        help_menu = self.menuBar().addMenu("&Help")
        about_action = QAction(f"&About {APP_NAME}", self)
        about_action.triggered.connect(self.about)
        help_menu.addAction(about_action)

    def _toggle_log(self, on):
        self.log.setVisible(on)
        self.b_log.setText("Hide log" if on else "Show log")

    def copy_log(self):
        QApplication.clipboard().setText(self.log.toPlainText())
        self.b_copy.setText("Copied")
        QTimer.singleShot(1500, lambda: self.b_copy.setText("Copy log"))

    def about(self):
        version = get_openvpn_version() or "not found"
        QMessageBox.about(
            self, f"About {APP_NAME}",
            f"<h3>{APP_NAME} {__version__}</h3>"
            "<p>A small OpenVPN client for Linux with one profile folder "
            "per country.</p>"
            "<p><b>This is not a VPN service.</b> You supply the OpenVPN "
            "profiles. It is not affiliated with any VPN provider.</p>"
            f"<p>OpenVPN: {version}</p>"
            "<p>Licensed under the MIT License.</p>",
        )

    def append_log(self, text):
        self.log.appendPlainText(text)

    def selected(self):
        item = self.list.currentItem()
        return item.data(Qt.UserRole) if item else None

    def reload_countries(self):
        ensure_vpn_dir()
        current = self.selected() or self.active
        try:
            countries = list_countries()
        except OSError as exc:
            self.append_log(f"» cannot read {VPN_DIR}: {exc}")
            countries = []
        self.list.blockSignals(True)
        self.list.clear()
        for d in countries:
            item = QListWidgetItem()
            item.setData(Qt.UserRole, d.name)
            self.list.addItem(item)
            if d.name == current:
                self.list.setCurrentItem(item)
        if self.list.currentRow() < 0 and self.list.count():
            self.list.setCurrentRow(0)
        self.list.blockSignals(False)
        self.refresh_ui()

    def refresh_ui(self):
        # list labels (mark the active country)
        for i in range(self.list.count()):
            item = self.list.item(i)
            name = item.data(Qt.UserRole)
            mark = ""
            if name == self.active and self.state != "disconnected":
                mark = "   ●" if self.state == "connected" else "   …"
            if not find_config(VPN_DIR / name):
                mark += "   (no .ovpn)"
            item.setText(f"{pretty(name)}{mark}")
            item.setIcon(QIcon(flag_pixmap(name, 26)))

        sel = self.selected()
        shown = sel or self.active
        self.flag.setPixmap(flag_pixmap(shown or "", 72))
        self.name.setText(pretty(shown) if shown else "No countries yet")
        self.btn_remove.setEnabled(bool(sel))

        labels = {
            "disconnected": ("Not connected", "off"),
            "connecting": (f"Connecting to {pretty(self.active or '')}…", "busy"),
            "reconnecting": (f"Reconnecting to {pretty(self.active or '')}…", "busy"),
            "connected": (f"Connected to {pretty(self.active or '')}", "on"),
            "disconnecting": ("Disconnecting…", "busy"),
        }
        text, kind = labels[self.state]
        self.status.setText(text)
        self.status.setProperty("kind", kind)
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)

        if self.state == "connected" and self.session:
            secs = time.time() - (self.session.get("since") or time.time())
            detail = format_duration(secs)
            if not self._dns_script:
                detail += "  ·  DNS outside tunnel"
            self.detail.setText(detail)
        elif self.state == "disconnected" and self.last_error:
            self.detail.setText(self.last_error)
        elif self.state == "disconnected":
            self.detail.setText(
                "Pick a country and press Connect." if self.list.count()
                else f"Add a country folder (with an .ovpn file) to {VPN_DIR}.")
        else:
            self.detail.setText(self.progress if self.state != "disconnecting" else "")

        if self.state == "connected" and not self._dns_script:
            self.dns_warning.setText(
                "DNS is not routed through the VPN: install resolvconf or "
                "update-systemd-resolved, or DNS queries may leak. See README.")
            self.dns_warning.show()
        else:
            self.dns_warning.hide()

        btn = self.btn_primary
        can_act = bool(sel) or (bool(self.active) and self.state != "disconnected")
        btn.setEnabled(can_act and self.state != "disconnecting")
        if self.state == "disconnected":
            btn.setText("Connect")
            btn.setProperty("kind", "connect")
        elif sel == self.active or not sel:
            btn.setText("Cancel" if self.state in ("connecting", "reconnecting") else "Disconnect")
            btn.setProperty("kind", "disconnect")
        else:
            btn.setText(f"Switch to {pretty(sel)}")
            btn.setProperty("kind", "connect")
        btn.style().unpolish(btn)
        btn.style().polish(btn)

    # ---------- add / remove
    def add_country(self):
        src = QFileDialog.getExistingDirectory(
            self, "Choose a folder with an OpenVPN config (.ovpn)", str(Path.home()))
        if not src:
            return
        src = Path(src).resolve()
        if not find_config(src):
            QMessageBox.warning(self, APP_NAME, f"No .ovpn / .conf file found in\n{src}")
            return

        try:
            src.relative_to(VPN_DIR.resolve())
            inside_vpn = True
        except ValueError:
            inside_vpn = False
        if inside_vpn:
            if src.parent == VPN_DIR.resolve():
                self.reload_countries()
            else:
                QMessageBox.information(
                    self, APP_NAME, "That folder is already inside the VPN folder.")
            return

        name, ok = QInputDialog.getText(self, "Add country", "Country name:",
                                        text=src.name.lower())
        name = re.sub(r"[^\w\- ]", "", name or "").strip()
        if not ok or not name:
            return
        if not safe_country_name(name):
            QMessageBox.warning(self, APP_NAME, "That name is not allowed.")
            return
        dest = VPN_DIR / name
        if dest.exists():
            QMessageBox.warning(self, APP_NAME, f"“{pretty(name)}” already exists.")
            return
        ensure_vpn_dir()
        try:
            shutil.copytree(src, dest)
        except OSError as exc:
            shutil.rmtree(dest, ignore_errors=True)
            QMessageBox.critical(self, APP_NAME, f"Could not copy the folder:\n{exc}")
            return
        harden_profile(dest)
        self.reload_countries()
        for i in range(self.list.count()):
            if self.list.item(i).data(Qt.UserRole) == name:
                self.list.setCurrentRow(i)

    def remove_country(self):
        name = self.selected()
        if not name:
            return
        if name == self.active and self.state != "disconnected":
            QMessageBox.information(self, APP_NAME, "Disconnect from this country first.")
            return
        folder = VPN_DIR / name
        if folder.resolve().parent != VPN_DIR.resolve():
            return
        if QMessageBox.question(
                self, "Remove country",
                f"Remove {pretty(name)}?\n\nThe folder {folder} will be moved to the trash.",
        ) != QMessageBox.Yes:
            return
        if not QFile.moveToTrash(str(folder)):
            if QMessageBox.question(
                    self, "Remove country",
                    "Could not move it to the trash. Delete it permanently?",
            ) != QMessageBox.Yes:
                return
            shutil.rmtree(folder, ignore_errors=True)
        self.reload_countries()

    # ---------- connect / disconnect
    def on_primary(self):
        sel = self.selected()
        if not sel:
            if self.state != "disconnected" and self.active:
                self.pending = None
                self.disconnect()
            return
        if self.state != "disconnected" and sel == self.active:
            self.pending = None
            self.disconnect()
        else:
            self.connect_to(sel)

    def connect_to(self, country):
        if self.state != "disconnected":
            if country != self.active:
                self.pending = country
                self.disconnect()
            return

        if not safe_country_name(str(country)):
            QMessageBox.warning(self, APP_NAME, "That country name is not valid.")
            return
        folder = VPN_DIR / country
        if not folder.is_dir():
            QMessageBox.warning(self, APP_NAME, f"Folder not found:\n{folder}")
            return

        missing = []
        if not (OPENVPN and os.path.isfile(OPENVPN) and os.access(OPENVPN, os.X_OK)):
            missing.append("openvpn")
        pkexec = shutil.which("pkexec")
        if not (pkexec and os.access(pkexec, os.X_OK)):
            missing.append("pkexec")
        if missing:
            QMessageBox.critical(
                self, APP_NAME,
                f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} not installed.\n\n"
                f"Install with:\n    sudo apt install {' '.join(missing)}")
            return

        config = find_config(folder)
        if not config:
            QMessageBox.warning(self, APP_NAME, f"No .ovpn file in {folder}")
            return

        # A profile can hook scripts/plugins that OpenVPN will run as root.
        hooks = config_script_directives(config)
        if hooks:
            answer = QMessageBox.warning(
                self, APP_NAME,
                "This profile contains directives that OpenVPN will run as root:\n\n"
                f"    {', '.join(hooks)}\n\n"
                "Only connect if you trust this profile. Connect anyway?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return

        fixed = harden_private_keys(folder)
        if fixed:
            self.append_log(f"» tightened permissions on {fixed} private key file(s)")

        auth = needs_credentials(config)
        if auth and not all(read_credentials()):
            dlg = CredentialsDialog(self, "This VPN needs a username and password.")
            if dlg.exec() != QDialog.Accepted:
                return

        # Two OpenVPN clients fight over the same routes (and the same account),
        # which leaves you with no internet - stop the other one first.
        others = other_openvpn_pids()
        if others and QMessageBox.question(
                self, APP_NAME,
                "Another OpenVPN is already running (pid "
                f"{', '.join(map(str, others))}), probably started from a terminal.\n\n"
                "Two VPNs at once break your internet connection. "
                "Stop it and connect?",
        ) != QMessageBox.Yes:
            return

        dns_script = detect_dns_script()
        dns_skipped = bool(dns_script) and bool({"up", "down"} & set(hooks))
        dns_script = dns_script_for_profile(hooks, dns_script)
        port = free_port()
        mgmt_pw = secrets.token_urlsafe(24)
        try:
            write_private(MGMT_PW_FILE, mgmt_pw + "\n")
            write_private(LOG_FILE, "")  # pre-created so it stays owned/readable by us
            write_private(PID_FILE, "")  # pre-created, OpenVPN overwrites it as root
        except OSError as exc:
            QMessageBox.critical(self, APP_NAME,
                                 f"Could not write to {CONF_DIR}:\n{exc}")
            return

        args = [
            OPENVPN, "--cd", str(folder), "--config", config.name,
            "--daemon", "cyberguard",
            "--writepid", str(PID_FILE),
            "--log-append", str(LOG_FILE),
            "--management", "127.0.0.1", str(port), str(MGMT_PW_FILE),
            "--auth-retry", "none",
            # The server routes all IPv6 into the tunnel without giving us an IPv6
            # address, so IPv6 traffic would silently hang. This is the block-ipv6
            # recipe from the OpenVPN manual: give tun0 a dummy IPv6 config, route
            # all IPv6 there, and answer it with "no route". Apps fall back to
            # IPv4 at once, and IPv6 still can't leak around the VPN.
            "--ifconfig-ipv6", "fd15:53b6:dead::2/64", "fd15:53b6:dead::1",
            "--block-ipv6",
        ]
        if auth:
            args += ["--auth-user-pass", str(AUTH_FILE)]
        if dns_script:
            args += ["--script-security", "2", "--up", dns_script,
                     "--down", dns_script, "--down-pre"]

        self.active = country
        self.session = {
            "country": country, "port": port, "pw": mgmt_pw,
            "pid": None, "since": None, "started": time.time(),
            "dns": bool(dns_script),
        }
        self._dns_script = dns_script
        self.last_error = ""
        self._log_pos = 0
        self._buf = ""
        self._pid_probe_at = 0.0
        self._cancelled = False
        self._disconnect_deadline = None
        self.state = "connecting"
        self.progress = "Waiting for authorization…"
        self.log.clear()
        self.append_log(f"» profile: {config}")
        if dns_skipped:
            self.append_log(
                "» profile defines up/down; automatic DNS setup skipped "
                "(DNS may not be tunneled)")
        elif dns_script:
            self.append_log(f"» DNS via {dns_script}")
        else:
            self.append_log(
                "» DNS: no resolvconf/update-systemd-resolved; DNS will not be tunneled")

        if others:
            # one password prompt: stop the other openvpn, wait for it, then start ours
            pids = " ".join(map(str, others))
            script = (
                f"kill -TERM {pids}; i=0; "
                f"while kill -0 {pids} 2>/dev/null && [ $i -lt 50 ]; "
                "do sleep 0.2; i=$((i+1)); done; "
                f"exec {shlex.join(args)}"
            )
            cmd = ["/bin/sh", "-c", script]
        else:
            cmd = args
        self.append_log(f"$ pkexec {shlex.join(cmd)}")

        # pkexec returns as soon as openvpn has daemonized (or failed / was cancelled)
        self.proc = QProcess(self)
        self.proc.setProcessChannelMode(QProcess.MergedChannels)
        self.proc.finished.connect(self._on_pkexec_finished)
        self.proc.errorOccurred.connect(self._on_proc_error)
        self.proc.start("pkexec", cmd)
        self.refresh_ui()

    def _on_pkexec_finished(self, code, _status):
        proc, self.proc = self.proc, None
        out = bytes(proc.readAll()).decode(errors="replace").strip() if proc else ""
        if out:
            self.append_log(out)
        if self.state == "disconnected":
            return
        if code == 0 and not self._cancelled:
            return  # openvpn is running in the background; the tick timer follows it

        self._read_log()
        if self.state == "disconnecting":
            # user cancelled/switched while the password prompt was open
            self._set_disconnected()
            return
        if not self.last_error:
            self.last_error = {
                126: "Authorization was cancelled.",
                127: "Not authorized to run OpenVPN.",
            }.get(code, f"OpenVPN failed to start (code {code}). See log.")
        self.pending = None
        self._set_disconnected()

    def _on_proc_error(self, err):
        if err == QProcess.FailedToStart:
            self.proc = None
            self.last_error = "Could not start pkexec."
            self._set_disconnected()

    def disconnect(self):
        s = self.session
        if not s or self.state == "disconnected":
            return
        if self.proc is not None:  # still at the password prompt
            self._cancelled = True
            self.state = "disconnecting"
            self.refresh_ui()
            self.proc.kill()
            return
        if self.state == "disconnecting":
            return

        self.state = "disconnecting"
        self._disconnect_deadline = time.time() + 12
        self._kill_on_pid = False
        self.refresh_ui()
        worker = MgmtCommandThread(
            s["port"], s["pw"], "signal SIGTERM", timeout=2.0, parent=self)
        self._worker = worker
        self._workers.add(worker)
        worker.succeeded.connect(self._on_disconnect_sent)
        worker.failed.connect(self._on_disconnect_failed)
        worker.finished.connect(lambda w=worker: self._on_worker_finished(w))
        worker.start()

    def _on_worker_finished(self, worker):
        self._workers.discard(worker)
        if worker is self._worker:
            self._worker = None
        worker.deleteLater()

    def _on_disconnect_sent(self, _reply):
        if self.sender() is self._worker and self.state == "disconnecting":
            self.append_log("» disconnect requested")

    def _on_disconnect_failed(self, message):
        if self.sender() is not self._worker or self.state != "disconnecting":
            return
        self.append_log(f"» management interface unavailable ({message})")
        s = self.session
        if not s:
            self._set_disconnected()
            return
        pid = s.get("pid") or read_pid_file()
        if pid and pid_is_openvpn(pid):
            self.append_log(f"» asking pkexec to stop OpenVPN (pid {pid})")
            QProcess.startDetached("pkexec", ["kill", "-TERM", str(pid)])
        else:
            # The daemon may still be starting; wait for its pid (and kill it
            # then) instead of starting a second VPN behind its back.
            self._kill_on_pid = True
            self.append_log("» waiting for the OpenVPN pid before stopping it")

    def _read_log(self):
        try:
            with open(LOG_FILE, "rb") as f:
                f.seek(self._log_pos)
                data = f.read()
                self._log_pos = f.tell()
        except OSError:
            return
        self._buf += data.decode(errors="replace")
        *lines, self._buf = self._buf.split("\n")
        for line in lines:
            line = line.rstrip()
            if line:
                self.append_log(line)
                self._parse(line)

    def _parse(self, line):
        if not self.session:
            return
        steps = (
            ("UDPv4 link remote", "Contacting server…"),
            ("TCPv4_CLIENT link remote", "Contacting server…"),
            ("Peer Connection Initiated", "Server reached, setting up tunnel…"),
            ("TLS key negotiation failed", "Server not answering, retrying…"),
            ("TUN/TAP device", "Configuring network…"),
        )
        for needle, text in steps:
            if needle in line:
                self.progress = text
                self.refresh_ui()
                return
        if "Initialization Sequence Completed" in line:
            self.state = "connected"
            self.session["since"] = time.time()
            self._save_state()
        elif "AUTH_FAILED" in line:
            self.last_error = "Authentication failed — check your credentials."
        elif "Cannot resolve host" in line or "RESOLVE: Cannot resolve" in line:
            self.last_error = "Cannot resolve the VPN server — are you online?"
        elif "Options error" in line:
            self.last_error = "OpenVPN configuration error (see log)."
        elif "Cannot open TUN/TAP" in line:
            self.last_error = "Could not open the VPN network device (see log)."
        elif "SIGUSR1[soft" in line or "Restart pause" in line:
            if self.state == "connected":
                self.state = "reconnecting"
        elif "Exiting due to fatal error" in line and not self.last_error:
            self.last_error = "OpenVPN stopped with a fatal error (see log)."
        else:
            return
        self.refresh_ui()

    def _save_state(self):
        if not self.session:
            return
        try:
            write_private(STATE_FILE, json.dumps(self.session))
        except OSError as exc:
            self.append_log(f"» could not save session state: {exc}")

    def _set_disconnected(self):
        self.state = "disconnected"
        self.session = None
        self._dns_script = None
        self._disconnect_deadline = None
        self._cancelled = False
        self._kill_on_pid = False
        discard_session_files()
        nxt, self.pending = self.pending, None
        self.active = None
        self.refresh_ui()
        if nxt:
            self.connect_to(nxt)

    # ---------- follow the background openvpn process
    def _on_tick(self):
        s = self.session
        if s is None or self.proc is not None:
            return
        self._read_log()
        if self.session is None:
            return

        if self.state == "disconnecting":
            pid = s.get("pid") or read_pid_file()
            if pid and pid_is_openvpn(pid):
                if not s.get("pid"):
                    s["pid"] = pid
                    self._save_state()
                if self._kill_on_pid:
                    self._kill_on_pid = False
                    self.append_log(f"» asking pkexec to stop OpenVPN (pid {pid})")
                    QProcess.startDetached("pkexec", ["kill", "-TERM", str(pid)])
                if self._disconnect_deadline and time.time() > self._disconnect_deadline:
                    self.last_error = ("Could not stop OpenVPN. Try Disconnect again "
                                       "or stop it manually.")
                    self.state = "connected"
                    self._disconnect_deadline = None
                    self.refresh_ui()
                return
            if self._disconnect_deadline and time.time() > self._disconnect_deadline:
                self.append_log("» openvpn exited")
                self._set_disconnected()
            return

        if not s.get("pid"):
            pid = read_pid_file()
            if pid and pid_is_openvpn(pid):
                s["pid"] = pid
                self._save_state()
            else:
                # Fallback for systems where --writepid did not work.  Probe at
                # most once a second so a slow management interface cannot
                # stall the GUI on every tick.
                now = time.time()
                if now - self._pid_probe_at >= 1.0:
                    self._pid_probe_at = now
                    try:
                        reply = mgmt_command(s["port"], s["pw"], "pid", timeout=0.3)
                        m = re.search(r"pid=(\d+)", reply)
                        if m:
                            s["pid"] = int(m.group(1))
                            self._save_state()
                    except OSError:
                        pass
                if not s.get("pid"):
                    if time.time() - s.get("started", 0) > 20:
                        self.last_error = self.last_error or "OpenVPN did not start (see log)."
                        self._set_disconnected()
                    return

        if not pid_is_openvpn(s["pid"]):
            self.append_log("» openvpn exited")
            self._set_disconnected()
            return
        if self.state == "connected":
            self.refresh_ui()

    def _reattach(self):
        s = load_state()
        if not s:
            discard_session_files()
            return
        pid = s.get("pid") or read_pid_file()
        if not pid or not pid_is_openvpn(pid):
            discard_session_files()
            return
        s["pid"] = pid
        self.session, self.active = s, s["country"]
        self._dns_script = detect_dns_script() if s.get("dns") else None
        self.state = "connected"
        try:
            self._log_pos = LOG_FILE.stat().st_size
            reply = mgmt_command(s["port"], s["pw"], "state", until=(b"END",), timeout=1.0)
            if "CONNECTED" not in reply:
                self.state = "reconnecting"
        except OSError as exc:
            self.last_error = f"Could not reach OpenVPN management interface: {exc}"
        self.append_log(f"» re-attached to running OpenVPN (pid {s['pid']})")
        self.refresh_ui()

    def _disconnect_blocking(self) -> None:
        """Stop OpenVPN synchronously; used when the window is closing."""
        s = self.session
        if not s:
            return
        if self.proc is not None:
            self.proc.kill()
            return
        try:
            mgmt_command(s["port"], s["pw"], "signal SIGTERM", timeout=2.0)
            return
        except OSError:
            pass
        pid = s.get("pid") or read_pid_file()
        if pid and pid_is_openvpn(pid):
            QProcess.startDetached("pkexec", ["kill", "-TERM", str(pid)])

    def closeEvent(self, event):
        for worker in list(self._workers):
            if worker.isRunning() and not worker.wait(3000):
                worker.terminate()
                worker.wait(1000)
        if self.state == "disconnected":
            return event.accept()

        box = QMessageBox(self)
        box.setWindowTitle(APP_NAME)
        if self.state == "connecting":
            box.setText(f"CyberGuard is still connecting to {pretty(self.active)}.")
        else:
            box.setText(f"The VPN ({pretty(self.active)}) is still on.")
        quit_disc = box.addButton("Disconnect and quit", QMessageBox.AcceptRole)
        keep_text = ("Quit anyway" if self.state == "connecting"
                     else "Quit, keep VPN on")
        keep = box.addButton(keep_text, QMessageBox.DestructiveRole)
        box.addButton(QMessageBox.Cancel)
        box.exec()
        if box.clickedButton() is quit_disc:
            self.pending = None
            self._disconnect_blocking()
            event.accept()
        elif box.clickedButton() is keep:
            if self.proc is not None:
                self.proc.kill()
            event.accept()
        else:
            event.ignore()


STYLE = """
QWidget { background: #12161c; color: #e6e9ee; font-size: 10.5pt; }
QMenuBar { background: #12161c; }
QMenuBar::item:selected { background: #24425f; }
QMenu { background: #181e26; border: 1px solid #262e3a; }
QMenu::item:selected { background: #24425f; }
QListWidget { background: #181e26; border: 1px solid #262e3a; border-radius: 8px; padding: 4px; }
QListWidget::item { padding: 8px; border-radius: 6px; }
QListWidget::item:selected { background: #24425f; color: #ffffff; }
QPushButton { background: #1f2630; border: 1px solid #2c3644;
              border-radius: 6px; padding: 6px 12px; }
QPushButton:hover { background: #263040; }
QPushButton:disabled { color: #5d6672; }
QPushButton#primary { font-size: 12pt; font-weight: 600; border: none; }
QPushButton#primary[kind="connect"] { background: #1f8f5a; }
QPushButton#primary[kind="connect"]:hover { background: #24a467; }
QPushButton#primary[kind="disconnect"] { background: #b63a3a; }
QPushButton#primary[kind="disconnect"]:hover { background: #cc4545; }
QPushButton#primary:disabled { background: #2a313b; }
QLabel#section { font-weight: 600; color: #9aa4b2; }
QLabel#country { font-size: 18pt; font-weight: 600; }
QLabel#status { font-size: 11pt; font-weight: 600; padding: 4px 10px; }
QLabel#status[kind="on"] { color: #3fd68a; }
QLabel#status[kind="off"] { color: #9aa4b2; }
QLabel#status[kind="busy"] { color: #f0b84a; }
QLabel#muted { color: #8792a2; }
QLabel#warning { color: #f0b84a; font-size: 9.5pt; }
QPlainTextEdit { background: #0d1015; border: 1px solid #262e3a; border-radius: 6px; }
QLineEdit { background: #181e26; border: 1px solid #2c3644; border-radius: 6px; padding: 5px; }
"""


def app_icon() -> QIcon:
    icon = QIcon.fromTheme("cyberguard")
    if not icon.isNull():
        return icon
    asset = Path(__file__).resolve().parent / "assets" / "cyberguard.svg"
    if asset.is_file():
        icon = QIcon(str(asset))
    if icon.isNull():
        icon = QIcon.fromTheme("network-vpn")
    return icon


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cyberguard",
        description="A small OpenVPN client with one profile folder per country.",
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    parser.add_argument("--vpn-dir", type=Path,
                        help="folder containing one profile per country")
    parser.add_argument("--conf-dir", type=Path,
                        help="folder for credentials, session state and logs")
    args = parser.parse_args(list(argv) if argv is not None else None)
    configure_paths(args.vpn_dir, args.conf_dir)

    app = QApplication([sys.argv[0]])
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setDesktopFileName("cyberguard")
    app.setWindowIcon(app_icon())
    app.setStyleSheet(STYLE)

    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())




