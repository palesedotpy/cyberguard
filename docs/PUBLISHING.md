# Publishing checklist

The repository is already wired to
[`palesedotpy/cyberguard`](https://github.com/palesedotpy/cyberguard) and the
empty remote exists. Work through this list before the first push.

## 1. Check the identity and links

The copyright line, package author, badge URLs, and issue-template links use
`palesedotpy`. If you publish under a different account or organisation, replace
it everywhere:

```bash
grep -rn "palesedotpy" --exclude-dir=.git --exclude-dir=dist --exclude-dir=build .
```

| File | What it controls |
| --- | --- |
| `LICENSE` | Copyright holder |
| `pyproject.toml` | Package author and project URLs |
| `README.md` | Badges and clone URL |
| `CHANGELOG.md` | Compare/release links |
| `.github/ISSUE_TEMPLATE/config.yml` | Security and discussions links |
| `CODE_OF_CONDUCT.md`, `SECURITY.md` | Maintainer contact links |

`docs/PUBLISHING.md` and the README screenshot are the only remaining
project-specific files.

## 2. Regenerate the screenshot (optional)

`docs/screenshot.png` was rendered headlessly with sample profiles. Re-create it
after UI changes with Qt's offscreen platform, or replace it with a screenshot
from your desktop.

## 3. Check for secrets

```bash
git status --short
git grep -nI -E "(BEGIN [A-Z ]*PRIVATE KEY|auth-user-pass [^ ]|password=)" || true
```

`.gitignore` excludes `*.ovpn`, `*.key`, `auth.txt`, `state.json`, logs, and
other common secret filenames, but always review `git status` before committing.
Never commit real VPN profiles or credentials.

## 4. Run the checks locally

```bash
ruff check .
QT_QPA_PLATFORM=offscreen python3 -m pytest
python3 -m build
```

The included GitHub Actions workflow runs lint, the test matrix
(Python 3.9–3.13), and a package build on every push and pull request.

## 5. Push the first commit

The remote is already configured as `origin`. If you start from a fresh
checkout instead:

```bash
git init
git add .
git commit -m "Initial release"
git branch -M main
git remote add origin git@github.com:palesedotpy/cyberguard.git
```

Then push:

```bash
git push -u origin main
```

In the GitHub repository settings:

- Enable **Issues**.
- Enable **Discussions** if you want the link in
  `.github/ISSUE_TEMPLATE/config.yml` to work, or remove that link.
- Enable **Private vulnerability reporting** under *Security* so the link in
  `SECURITY.md` works.
- Add a description and topics (`openvpn`, `vpn`, `linux`, `pyside6`).
- Optionally protect `main` and require the CI checks to pass.

## 6. Release

```bash
git tag -a v1.1.0 -m "CyberGuard 1.1.0"
git push origin v1.1.0
```

Attach `dist/cyberguard-1.1.0-py3-none-any.whl` and the source archive to the
GitHub release. The `CHANGELOG.md` already contains the 1.1.0 entry; add a new
section for the next version.

## Notes

- PySide6's licensing (LGPL) and Qt's licensing apply to the GUI toolkit; the
  application itself is MIT. Users install PySide6 from their distribution or
  PyPI, so it is not vendored here.
- This project is a front-end only. Do not describe it as providing a VPN
  service, and keep the disclaimer in `README.md`.
