# Contributors

`python-pam` is licensed under the MIT License (see [LICENSE](LICENSE)).
Contributors are listed below in chronological order by date of first
contribution, along with a summary of their contributions.

## 2007

- **Chris AtLee** (`chris@atlee.ca`) — Original author of the MIT-licensed
  `pam.py` ctypes wrapper (`PamHandle`, `PamMessage`, `PamResponse`, `PamConv`,
  `pam_start`, `pam_authenticate`, `pam_setcred`, `pam_end`, `pam_strerror`,
  and the conversation callback).

## 2011–2026

- **David Ford** (`@FirefighterBlu3`, `david@blue-labs.org`) — Project owner
  and maintainer since forking Chris AtLee's `pam.py` in December 2011.
  Contributions include:
  - Python 3 support and string encoding, `pam_end` cleanup, `pam_setcred`
    credential reset (`resetcreds`, informed by remarks from **Leon Walker**),
    `readline` prefill in the CLI example, and PyPI / Arch Linux (`PKGBUILD`)
    packaging (2011–2014).
  - Defensive check for `libpam.pam_end` availability (bug #6, reported by
    **`@NIPE-SYSTEMS`**) and distribution `LICENSE` packaging (2018).
  - `PAM_TTY` setup via `pam_set_item()` for `pam_securetty` / root logins,
    code quality tooling, and passive `PamAuthenticator` class refactor
    (`d8da550`, 2019).
  - Rewrite splitting `pam/__init__.py` and `pam/__internals.py` while
    integrating Laurie Reeves's session and environment management into
    `PamAuthenticator` (`f7c5090`), exporting `PAM_*` constants, `my_conv`
    refactoring, mocked unit test suite, and `tox` / `pytest` / `mypy` /
    `pylint` / `flake8` / `bandit` setup (2021–2022).
  - Poetry migration, Python 3 modernization, removal of Python 2 / `six`
    support, thread-safe `pam.authenticate()` with shared `libpam` loading
    (#40), `resetcreds` documentation (#52), OpenSSF Scorecard and Best
    Practices hardening, PyPI trusted publishing CI, and ongoing maintenance
    (2025–2026).

## 2015

- **Jeremy Archer** (`@fatlotus`) — Added module-level `authenticate()`
  compatibility wrapper ([PR #3](https://github.com/FirefighterBlu3/python-pam/pull/3),
  `ec174e0`, 2015-04-19).
- **Sky Higgins** (`@skylize`) — Fixed Arch Linux `PKGBUILD` dependency syntax,
  `makedepends`, missing signature/checksum, and `ChangeLog` path
  ([PR #4](https://github.com/FirefighterBlu3/python-pam/pull/4),
  `e796415`–`b9b8858`, 2015-06-23).
- **Will Mortensen** (`@willmo`) — Hardened ctypes safety and memory handling
  in `pam.py`: clarified `PamHandle` usage, fixed `pam_strerror()` signature
  and call ordering relative to `pam_end()`, avoided using `pam_handle_t` after
  `pam_start()` failure, simplified pointer usage and fixed `calloc()` buffer
  sizing/argtypes in `my_conv()`, disallowed NUL bytes in username/password/
  service strings, and improved Python 2 unicode encoding and early `c_char_p`
  conversion ([PR #5](https://github.com/FirefighterBlu3/python-pam/pull/5),
  `4d030b5`–`bf50887`, 2015-12-16 to 2015-12-17).

## 2018

- **Nate Tangsurat** (`@e4r7hbug`) & **Hugo van Kemenade** (`@hugovk`) —
  Updated README and `setup.py` to signal Markdown `long_description_content_type`
  for PyPI rendering ([PR #11](https://github.com/FirefighterBlu3/python-pam/pull/11),
  `9eecd58`, 2018-10-31 to 2018-11-14; Markdown guidance and review by `@hugovk`).

## 2019

- **Cody Piersall** (`@codypiersall`) — Added `long_description_content_type`
  in `setup.py` for PyPI README rendering
  ([PR #14](https://github.com/FirefighterBlu3/python-pam/pull/14), `a6b4c7a`,
  2019-02-22).
- **Niko Wenselowski** (`@okin`) — Added `pam_acct_mgmt()` verification after
  `pam_authenticate()` to check account availability/expiration, and removed a
  redundant semicolon ([PR #16](https://github.com/FirefighterBlu3/python-pam/pull/16),
  `b7ae2fe`, `f8be2a3`, 2019-07-10).

## 2020

- **Laurie Reeves** (`@LaurieReeves`) — Authored PAM session and environment
  management for `PamAuthenticator`: `open_session()`, `close_session()`,
  `end()`, `putenv()`, `getenv()`, `getenvlist()`, `misc_setenv()`
  (`libpam_misc`), `PAM_XDISPLAY`, `env=` and `call_end=` arguments on
  `authenticate()`, conversation message capture (`self.messages`), and the
  session/environment CLI example
  ([PR #19](https://github.com/FirefighterBlu3/python-pam/pull/19), `0efa0ea`,
  2020-02-14; integrated out-of-band into `f7c5090`).
- **Florian Best** (`@spaceone`) — Contributed a PyPAM-compatible ctypes module
  (`PAM.py`) defining the full set of Linux-PAM `PAM_*` constants, `__all__`,
  `pam_misc_setenv()`, and `PAM_XDISPLAY`
  ([PR #21](https://github.com/FirefighterBlu3/python-pam/pull/21), `24bc5ad`,
  `414babf`, `3149c97`, 2020-06-23). Its `class pam()` / `class error` API was
  later replaced by `PamAuthenticator` in `f7c5090`, while the `PAM_*` constant
  definitions and `__all__` list carried forward into `pam/__internals.py` and
  `pam/__init__.py`.

## 2021

- **Aurélien Bompard** (`@abompard`) — Added multi-factor authentication (MFA)
  support in the conversation callback so the password is only submitted once
  rather than duplicated across subsequent prompts
  ([PR #22](https://github.com/FirefighterBlu3/python-pam/pull/22), `03b538f`,
  2021-06-03; re-applied after the rewrite in
  [PR #25](https://github.com/FirefighterBlu3/python-pam/pull/25), `a8c17c3`,
  2021-09-24), and fixed a missing import in `setup.py`
  ([PR #24](https://github.com/FirefighterBlu3/python-pam/pull/24), `d2d7966`,
  2021-09-24).

## 2022

- **Aaron Deadman** (`@adeadman`) — Contributed Python 2 compatibility fixes
  (`super()`, `.format()`, and `setup.py` `find_packages` import) merged into
  the `develop` branch
  ([PR #36](https://github.com/FirefighterBlu3/python-pam/pull/36), `289942d`,
  `5e02b9b`, 2022-07-14).

## 2024

- **Ray Strode** (`@halfline`) — Rooted conversation and closure data
  (`self.app_data`, `self.conv`) on `PamAuthenticator` to prevent premature
  garbage-collection crashes in `pam_lastlog` during session open
  ([PR #45](https://github.com/FirefighterBlu3/python-pam/pull/45), `bd1c6cd`,
  2024-09-27).

## 2025

- **Fabio Fantoni** (submitted by **Mike Gabriel**, `@sunweaver`) — Removed the
  deprecated `six` dependency from `src/pam` and `pyproject.toml`
  ([PR #47](https://github.com/FirefighterBlu3/python-pam/pull/47), `8d6f8ee`,
  2025-02-22).
- **Jia Tan** (`@crazytan`) — Added optional `mode` parameter support for
  `CDLL` library loading
  ([PR #48](https://github.com/FirefighterBlu3/python-pam/pull/48), `c0e064c`,
  2025-03-19).
- **Adam Williamson** (`@AdamWill`) — Moved the legacy `pam.py` example script
  out of the shipped package into `examples/pam.py` and added `graft examples`
  to `MANIFEST.in`
  ([PR #49](https://github.com/FirefighterBlu3/python-pam/pull/49), `3800b4b`,
  2025-07-04).
- **`@ElpyDE`** — Reported the incorrect `pam.authenticate()` usage example in
  `README.md` (fixed in `e14dcc5`, 2025-12-12).
