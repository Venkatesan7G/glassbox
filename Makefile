.PHONY: build test e2e

CARGO ?= cargo

build:
	$(CARGO) build --workspace

# Unprivileged unit and integration tests.
test:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) test --workspace
	node --test ui/cockpit/test/*.test.js

# Privileged end-to-end tests: disposable dev VM only (see CLAUDE.md).
e2e: build
	sh tests/e2e/run.sh
