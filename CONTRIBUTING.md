# Contributing

Thanks for looking. Read the Contributing section of the [README](README.md)
first. In short:

- Build and test **only in a disposable Linux VM** (the code needs high privileges).
- `make test` must pass (fmt, clippy with `-D warnings`, unit tests, cockpit tests).
- `make e2e` runs the privileged end-to-end tests, inside the VM only.
- New behaviour needs tests, including a negative security test (prove the box
  cannot do X).
- Requirement IDs (`SEC-`, `NET-`, `FAIL-` ...) in comments refer to
  [docs/DESIGN.md](docs/DESIGN.md).
- Security problems: see [SECURITY.md](SECURITY.md), not a public issue.

This repository is a copy; see the note in the README about how changes land.
