# CyberGuard

A small, focused OpenVPN GUI for Linux. Drop one folder per country (or per
server) into `~/Documents/vpn`, pick it from the list, and connect.

[![CI](https://github.com/palesedotpy/cyberguard/actions/workflows/ci.yml/badge.svg)](https://github.com/palesedotpy/cyberguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

![CyberGuard screenshot](docs/screenshot.png)

> **CyberGuard is a front-end, not a VPN service.** You bring your own OpenVPN
> profiles (from your employer, a VPN provider, or a server you run yourself).
> This project is not affiliated with, endorsed by, or sponsored by any VPN
> provider.

## Features

- One profile folder per country; flags are inferred from the folder name.
- Connect, disconnect, and switch countries with one click.
- Real OpenVPN: the app launches the system `openvpn` binary through `pkexec`,
  so the usual system password prompt applies.
- Disconnect through OpenVPN's local management interface, without a second
  password prompt.
- Stay connected after closing the window; the app re-attaches on restart.
- Credentials dialog for `auth-user-pass` profiles, stored in a `0600` file.
- Live OpenVPN log viewer with copy-to-clipboard.
- IPv6 leak protection (`--block-ipv6`) and a visible warning when DNS is not
  going through the tunnel.
- Warns before using a profile containing `up`/`down`/`plugin`/other hooks that
  OpenVPN would run as root.
- No telemetry, accounts, or background network calls.

## Requirements

- Linux (X11 or Wayland; the app uses Qt)
- Python 3.9+
- [PySide6](https://pypi.org/project/PySide6/) 6.4+
- OpenVPN (2.5+ recommended)
- `pkexec` (usually provided by `polkit`)
- Optional but strongly recommended: `resolvconf` or
  `update-systemd-resolved`, so VPN DNS is used while connected

Debian/Ubuntu:

```bash
sudo apt install python3-pyside6.qtwidgets openvpn pkexec
# optional, for DNS through the tunnel:
sudo apt install resolvconf
```

Fedora:

```bash
sudo dnf install python3-pyside6 openvpn polkit
# optional: sudo dnf install openvpn-systemd
```

Arch:

```bash
sudo pacman -S pyside6 openvpn polkit
# optional: sudo pacman -S openvpn-update-systemd-resolved
```

## Install

### From a checkout (recommended for development)

```bash
git clone https://github.com/palesedotpy/cyberguard.git
cd cyberguard
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e ".[dev]"
cyberguard
```

If your distribution does not ship `python3-venv`, install it first
(`sudo apt install python3-venv`) or use `pipx`.

### With pipx

```bash
pipx install .
cyberguard
```

### User-local desktop entry and icon

```bash
make install PREFIX="$HOME/.local"
```

This installs:

- `~/.local/bin/cyberguard`
- `~/.local/share/applications/cyberguard.desktop`
- `~/.local/share/icons/hicolor/scalable/apps/cyberguard.svg`

Make sure `~/.local/bin` is in your `PATH`. Uninstall with
`make uninstall PREFIX="$HOME/.local"`.

A system-wide install works the same way with `sudo make install`
(the default prefix is `/usr/local`).

## Profile layout

Each direct sub-folder of `~/Documents/vpn` is a profile:

```text
~/Documents/vpn/
├── france/
│   ├── openvpn.ovpn
│   ├── ca.crt
│   ├── client.crt
│   └── client.key
├── italy/
│   └── openvpn.ovpn
└── spain/
    └── openvpn.ovpn
```

`openvpn.ovpn` is preferred; any single `*.ovpn` or `*.conf` file is also
accepted. Relative paths inside the profile (for example `ca ca.crt`) work
because OpenVPN is started with `--cd` set to the profile folder.

Add profiles with the **+ Add** button, or copy the folders into
`~/Documents/vpn` yourself. The list refreshes automatically.

Set `CYBERGUARD_VPN_DIR` to use a different folder:

```bash
CYBERGUARD_VPN_DIR="$HOME/vpn" cyberguard --vpn-dir "$HOME/vpn"
```

## Usage

- **Connect / Disconnect**: double-click a country or use the big button.
- **Switch**: select another country while connected; the app disconnects and
  then connects to the new one.
- **Credentials**: the username and password for `auth-user-pass` profiles.
  They are saved to `~/.config/cyberguard/auth.txt` (mode `600`).
- **Quit while connected**: choose whether to disconnect or keep the VPN on.
  If you keep it on, the app re-attaches next time it starts.
- **Show log / Copy log**: inspect or copy the current OpenVPN log.
- Keyboard: `F5` refreshes the list, `Ctrl+Enter` toggles the selected
  connection, `Ctrl+Q` quits.

Connecting asks for your system password through `pkexec`, because OpenVPN
needs root. Disconnecting uses OpenVPN's password-protected local management
interface and needs no second prompt.

## Security and privacy

Read this before using CyberGuard with profiles you did not create yourself.

### Profiles are trusted code

An OpenVPN profile can contain `up`, `down`, `route-up`, `plugin`,
`tls-verify`, and similar directives. OpenVPN runs as root here, so a
malicious profile could execute arbitrary commands after you authenticate.
CyberGuard scans the profile and asks for confirmation before connecting if it
finds any of these directives, but it does **not** sandbox OpenVPN. Only use
profiles you trust.

### DNS

OpenVPN routes IP traffic through the tunnel when the profile uses
`redirect-gateway` (as most commercial profiles do). DNS is separate. CyberGuard
installs the VPN DNS settings only when it finds a known helper:

- `/etc/openvpn/update-resolv-conf` plus `/sbin/resolvconf`, or
- `/etc/openvpn/update-systemd-resolved` plus `resolvectl`.

If neither is available, the app shows a **DNS is not routed through the VPN**
warning while connected, and your DNS queries may go to your router or another
resolver outside the tunnel. Install `resolvconf`/`update-systemd-resolved`, or
set `CYBERGUARD_DNS_SCRIPT` to a compatible up/down script. If another tool
manages DNS (Tailscale, NetworkManager, systemd-resolved), make sure the two do
not fight over `/etc/resolv.conf`.

### IPv6

CyberGuard adds OpenVPN's `--block-ipv6` recipe so IPv6 traffic cannot leak
around an IPv4-only tunnel. IPv6-only sites may therefore fail while connected;
dual-stack applications fall back to IPv4.

### Credentials

`~/.config/cyberguard/auth.txt` stores the username and password in plain text,
readable only by your user (`0600`). This is a compromise for a desktop client
that must hand credentials to a root process. Use a provider-specific or
revocable password where possible, and delete the file when you no longer need
it.

### What the app does not do

- It does not include or sell VPN service.
- It does not collect telemetry or contact any server of its own.
- It does not modify routes or DNS itself; OpenVPN does that.
- It does not hide your traffic from the VPN provider. HTTPS still protects
  content end-to-end, but the provider can see connection metadata and
  unencrypted traffic.

## Troubleshooting

### "openvpn is not installed" / "pkexec is not installed"

Install the missing package (`sudo apt install openvpn pkexec`). CyberGuard
looks for `openvpn` in `PATH` and then `/usr/sbin/openvpn`. To use a custom
binary:

```bash
CYBERGUARD_OPENVPN=/path/to/openvpn cyberguard
```

### Authorization was cancelled

`pkexec` needs a graphical polkit agent. On minimal window managers, start one
(for example `polkit-gnome` or `lxpolkit`) and try again.

### Connected, but no internet

- Check that the profile contains `redirect-gateway def1` (or equivalent).
- Check `ip route` for `0.0.0.0/1` and `128.0.0.0/1` routes through `tun0`.
- Make sure no other VPN is running. Two full-tunnel VPNs break routing;
  CyberGuard offers to stop another `openvpn` process before connecting.
- If DNS is broken, install `resolvconf` or use `CYBERGUARD_DNS_SCRIPT`.

### AUTH_FAILED

Open **Credentials…**, re-enter the username and password, and reconnect. Some
providers require a separate "VPN username" rather than your account email.

### Cannot resolve the VPN server

You are probably offline or your current DNS is broken. The app retries
according to the profile's `resolv-retry` setting.

### Where are the logs and settings?

```text
~/.config/cyberguard/openvpn.log   OpenVPN log
~/.config/cyberguard/auth.txt      credentials (mode 600)
~/.config/cyberguard/state.json    running session, used for re-attach
~/.config/cyberguard/mgmt.pw       random management password (mode 600)
```

To reset the app, disconnect first and remove `~/.config/cyberguard`. This does
not touch your profiles in `~/Documents/vpn`.

## Development

```bash
python3 -m pip install -e ".[dev]"
ruff check .
QT_QPA_PLATFORM=offscreen python3 -m pytest
```

The tests are headless and use temporary profile/config folders. They do not
require root, a display, or a real VPN connection.

Project layout:

```text
cyberguard.py                 the application
tests/                        unit and headless UI tests
assets/cyberguard.svg         application icon
packaging/cyberguard.desktop  desktop entry
docs/screenshot.png           README screenshot
docs/PUBLISHING.md            maintainer release checklist
```

### CLI

```text
cyberguard [--vpn-dir PATH] [--conf-dir PATH] [--version]
```

Environment variables:

| Variable | Meaning |
| --- | --- |
| `CYBERGUARD_VPN_DIR` | Profiles folder (default `~/Documents/vpn`) |
| `CYBERGUARD_CONF_DIR` | Config folder (default `~/.config/cyberguard`) |
| `CYBERGUARD_OPENVPN` | Path to the OpenVPN binary |
| `CYBERGUARD_DNS_SCRIPT` | Custom OpenVPN up/down DNS script |

## Contributing

Bug reports, profile-compatibility reports, and pull requests are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
For security issues, please follow [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
