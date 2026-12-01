# Contributing

Thanks for helping improve CyberGuard. This is a small Linux desktop utility;
clear bug reports and focused pull requests are especially valuable.

## Reporting bugs

Please include:

- Distribution and version (for example Debian 13, Ubuntu 24.04, Arch).
- Python version, PySide6 version, and `openvpn --version`.
- Steps to reproduce, expected behaviour, and actual behaviour.
- The OpenVPN log (**Show log → Copy log**) with secrets removed.
- Whether `resolvconf` or `update-systemd-resolved` is installed.

**Redact** usernames, passwords, private keys, server hostnames/IPs if they are
sensitive, and anything else you do not want public.

## Development setup

```bash
git clone https://github.com/palesedotpy/cyberguard.git
cd cyberguard
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e ".[dev]"
```

Run the app:

```bash
python3 cyberguard.py
```

Run checks:

```bash
ruff check .
QT_QPA_PLATFORM=offscreen python3 -m pytest
```

The tests do not need root, a display, or a real VPN. They use temporary
folders and Qt's offscreen platform.

## Code style

- Python 3.9+; keep the app compatible with the oldest supported version.
- Follow the existing style; `ruff` enforces imports, common bugs, and a
  100-character line length.
- Prefer small, focused functions and explicit error handling.
- Add tests for new pure helpers and for bug fixes where practical.
- Do not add telemetry, network calls, or new runtime dependencies without
  discussing them in an issue first.

## Pull requests

1. Open an issue for non-trivial changes so the approach can be discussed.
2. Keep the change focused; avoid unrelated formatting churn.
3. Update `README.md` and `CHANGELOG.md` when behaviour changes.
4. Make sure `ruff check .` and the test suite pass.
5. Describe how you tested the change, including the desktop environment and
   OpenVPN version if relevant.

## Secrets

Never commit VPN profiles, private keys, `auth.txt`, management passwords,
session state, or logs. `.gitignore` covers the usual names, but check
`git status` before committing.

## Security issues

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).
