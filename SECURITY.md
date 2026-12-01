# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.1.x | Yes |
| 1.0.x | No |

## Reporting a vulnerability

Please **do not** open a public issue. Report vulnerabilities privately through
GitHub's **Security → Report a vulnerability** tab on
[github.com/palesedotpy/cyberguard](https://github.com/palesedotpy/cyberguard/security/advisories/new).

Include the version, distribution, steps to reproduce, and impact. Please do not
attach real VPN profiles, private keys, credentials, or logs containing secrets.

You should receive an acknowledgement within a few days. We will coordinate a
fix and disclosure date with you.

## Threat model and known limitations

CyberGuard is a desktop front-end for OpenVPN. It deliberately gives OpenVPN
root through `pkexec` because that is what OpenVPN requires to create a tunnel
and change routes. Relevant threats:

### Profile content is trusted

An OpenVPN profile can contain `up`, `down`, `route-up`, `plugin`,
`tls-verify`, `client-connect`, and similar directives. These run as root.
CyberGuard warns before connecting if it spots them, but it does not sandbox or
audit the profile. A malicious profile can therefore execute arbitrary code on
your machine after you authenticate. Only use profiles you trust.

### VPN provider trust

Whoever runs the VPN server can see connection metadata and any traffic that is
not protected end-to-end (for example, plain HTTP). HTTPS protects content but
not the fact that you connected or which server you used. CyberGuard cannot
change this.

### DNS leaks

OpenVPN handles IP routing; DNS is a separate mechanism. If neither
`resolvconf`/`update-resolv-conf` nor `update-systemd-resolved` is installed,
CyberGuard cannot install the VPN's DNS servers. It shows a warning, but DNS
queries may still go to your router or another resolver outside the tunnel.
This is a known limitation, not a vulnerability.

### Credentials at rest

`~/.config/cyberguard/auth.txt` contains the VPN username and password in plain
text, mode `0600`. OpenVPN needs the credentials as a file, and the root process
must be able to read it. Use revocable or provider-specific passwords where
possible, and remove the file when it is no longer needed.

### Local management interface

OpenVPN's management interface is bound to `127.0.0.1` with a random password
stored in a `0600` file. The session state (including the management password)
is stored in a `0600` file so the app can re-attach after a restart. Any process
running as your user can read these files; this is equivalent to that user's
ability to control their own VPN session.

### No telemetry

The application makes no network requests of its own. It only talks to the
OpenVPN management interface on localhost.

## Out of scope

- DNS leaks when the required helper is not installed (the app warns).
- The VPN provider observing unencrypted traffic.
- Malicious profiles supplied by the user (the app warns, but cannot inspect
  arbitrary scripts or plugins safely).
- Issues caused by running multiple VPN clients simultaneously.
- Vulnerabilities in OpenVPN, Qt/PySide6, polkit, or the operating system.
