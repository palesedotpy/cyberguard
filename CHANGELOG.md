# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/).

## [1.1.0] - 2026-12-01

### Added

- Headless test suite (unit tests plus Qt offscreen UI smoke tests).
- GitHub Actions CI (lint, tests, package build) and issue/PR templates.
- `--vpn-dir`, `--conf-dir`, and `--version` command-line options.
- `CYBERGUARD_CONF_DIR`, `CYBERGUARD_OPENVPN`, and `CYBERGUARD_DNS_SCRIPT`
  environment variables.
- Application icon, desktop entry, `Makefile` install target, and README.
- Live DNS warning when no resolvconf/update-systemd-resolved helper is found.
- Confirmation dialog before using profiles with root-level script/plugin hooks.
- `--writepid` support so the daemon PID can be discovered reliably.
- Menu bar (File → Quit, Help → About), `F5`, `Ctrl+Enter`, and `Ctrl+Q`
  shortcuts, copy-log button, and accessible names/tooltips.
- Atomic, `0600` writes for credentials, state, management password, and logs.

### Fixed

- Switching country while the `pkexec` password prompt was open discarded the
  pending switch.
- Disconnecting could mark the session closed while OpenVPN was still starting,
  allowing a second VPN to be launched over it.
- `pid_is_openvpn()` matched any process whose arguments contained the string
  "openvpn"; it now checks `argv[0]` exactly.
- Re-attaching from a malformed or partially written `state.json` could raise
  `KeyError`/`ValueError`; the state is now validated and stale files cleaned up.
- Disconnect no longer blocks the GUI while the management interface times out.
- `QThread` objects could be accessed after deletion during repeated
  disconnects.
- The profiles folder and copied profiles are now private (`0700` directories,
  `0600` files); private keys are tightened before connecting.
- Long sessions now display days in the elapsed-time label.
- The app now recovers if `--writepid` is unavailable or the pid file is late.

### Changed

- `find_config()` prefers `openvpn.ovpn` over an arbitrary first match.
- `Add` refuses to copy the VPN folder into itself.
- Closing during a connection uses a synchronous disconnect so the daemon is
  not left running by accident.
- The log viewer keeps more lines (4000) and can copy its contents.

## [1.0.0] - 2025-11-27

### Added

- Initial single-file OpenVPN GUI: country folders, connect/disconnect/switch,
  `auth-user-pass` credentials, pkexec launch, local management interface,
  re-attach after restart, log viewer, and IPv6 leak protection.

[1.1.0]: https://github.com/palesedotpy/cyberguard/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/palesedotpy/cyberguard/releases/tag/v1.0.0
