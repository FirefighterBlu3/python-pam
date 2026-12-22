# ChangeLog

## 2.1.3 Latest
December 22, 2026

  - raise pylint to 4.2.1, tox to 4.71.1, mypy to 2.5.0, and pytest-env to 1.11.2
  - refresh the hashed CI tox pin to 4.71.1

## 2.1.2
December 15, 2026

  - raise tox to 4.69.1, pylint to 4.2.0, mypy to 2.4.1, flake8 to 7.5.0, and pytest-env to 1.11.1
  - raise tox-gh-actions to 3.5.1 so CI can load tox 4.69.1
  - bump filelock to 4.6.1 (4.2.4 is vulnerable; 4.6.1 is the newest clean 4.x)
  - refresh packaging to 26.4 and hashed CI pins

## 2.1.1
October 27, 2026

  - raise pylint to 4.1.3 (GHSA-22qq-2fwx-7p67)
  - bump filelock to 4.2.4 and setuptools to 84.2.1 (no clean same-major)
  - refresh pytest, tox, mypy, flake8, pytest-env, pip, and hashed CI pins

## 2.1.0
September 16, 2026

  - switch to poetry
  - merge outstanding PRs
  - make handle checks and make them more robust
  - update documentation with better example
  - remove py2 support
  - tox test suite set to py312 and py313
  - fix #40: `pam.authenticate()` no longer reuses a process-global
    `PamAuthenticator` (thread-safe concurrent auth); libpam ctypes bindings
    are loaded once and shared for performance
  - document threading model (do not share one `PamAuthenticator` across threads)
  - document when to use `resetcreds=True` vs `False` (#52)
  - bump pip to 26.2.1 (CVE-2026-13346 / GHSA-qwm4-qh6w-59xr)
  - refresh tox, pylint, mypy, pytest-env, and pip-tools pins
  - add GitHub Actions trusted publishing for PyPI

## 2.0.2
March 17, 2022

### Surface fixes

  - Fixed #31 whereby I changed the boolean response in 2.0.0 to a PAM constant. This reverts to the boolean response as existed in v1.8.5. The result code is still stored in the obj.code attribute
  - Added the PamAuthenticate.authenticate() method signature and docstring to both of the new and legacy interfaces
  - Changed the PamAuthenticate.authenticate() type hinting so it didn't interfere with the docstring
  - update the version to 2.0.2

### Under the hood changes
  - Start mocking the libpam methods so we can wholly disassociate ourselves from the underlying system. This lets us test more of the actual python code and lets us start injecting errors to test for


## Release 2.0.0
March 13, 2022

The surface functionality hasn't changed much but a few bugs have been fixed. Under the hood, a lot has changed. Functionality has now been moved into a class that helped with value tracking. I planned on removing Python 2 support but was convinced to leave it in for now as apparently there are still a lot of python2 users. 😕 🤷‍♂️

Most testing has moved to occur underneath tox, this is superior as it provides for testing in a clean environment and an installed environment.

### Merges
  - #22, #24, #25 by @abompard
  - #21 by @spaceone
  - #19 by @LaurieReeves (integrated out-of-band)
  - #16 by @okin
  - #14 by @codypiersall
  - #11 by @e4r7hbug and @hugovk
  - #5 by @willmo
  - #4 by @skylize
  - #3 by @fatlotus

### Features & Changes
  - Unit testing and code coverage is 100% for all automated methods. Some methods require a valid TEST_USERNAME and TEST_PASSWORD to function and those are marked SKIP if not found in the environment. Sorry :-} -- mocking the internals of libc and libpam are far too hairy for the trivial bit of testing that can be verified by hand

### Testing summary
  - bandit added for security checks
  - flake8 added for linting
  - mypy for type hinting
  - coverage added (generated reports go in htmlcov/
  - Multi-factor authentication is supported now from #25 @abompard
  - All of the constants are now exposed such as pam.PAM_SUCCESS or pam.PAM_PERM_DENIED
  - pam.authenticate(..., print_failure_messages=False) parameter was added to help your debugging

## 1.8.5
Nov 12, 2019
  - use pam_set_item() to set PAM_TTY for pam_securetty module
  - add a bunch of tools for code quality
  - refactored the class slightly so the module can be imported and passive at
    runtime until authentication is actually needed

## 1.8.4
June 15, 2018
  - include LICENSE file as some distributions rely on the presence of it
    rather than extracting from setup.py

## 1.8.3
March 22, 2018
  - add a test for the existence libpam.pam_end function

## 1.8.2
November 17th, 2014
  - add MANIFEST.in so README.md gets included for pypi (pip installs)

## 1.8.1
August 4, 2014
  - adapt, add files, package up for PyPi
  - adapt, add files, package up for github
  - adapt, add files, package up for ArchLinux

Start of forked copy from Chris AtLee 2011-Dec
