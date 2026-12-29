ROOT := $(CURDIR)
TARGET ?= all
VERSION ?=
REF ?=

.PHONY: help lint test test-rust test-python test-js release-dry-run release-python-dry-run release-npm-dry-run release release-python release-npm

help:
	@echo "ExStrip developer and release targets:"
	@echo "  make lint                    Run rustfmt, clippy (native + wasm)."
	@echo "  make test                    Run Rust, Python, and JS/WASM test suites."
	@echo "  make release-dry-run         Preview & trigger GitHub Actions dry-run (TARGET=all|python|npm)."
	@echo "  make release-python-dry-run  Trigger PyPI release workflow dry-run."
	@echo "  make release-npm-dry-run     Trigger npm release workflow dry-run."
	@echo "  make release                 Tag & trigger automated GitHub release from main (TARGET=all|python|npm, VERSION=X.Y.Z)."
	@echo "  make release-python          Tag & trigger PyPI release from main."
	@echo "  make release-npm             Tag & trigger npm release from main."

lint:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --lib --target wasm32-unknown-unknown -- -D warnings

test-rust:
	cargo test --locked --release

test-python:
	pytest python/tests -v

test-js:
	cd js && npm run build:wasm && npm test

test: test-rust test-python test-js

release-dry-run:
	@node "$(ROOT)/scripts/release/trigger-release.mjs" --dry-run --target "$(TARGET)" $(if $(VERSION),--version "$(VERSION)",) $(if $(REF),--ref "$(REF)",)

release-python-dry-run:
	@node "$(ROOT)/scripts/release/trigger-release.mjs" --dry-run --target python $(if $(VERSION),--version "$(VERSION)",) $(if $(REF),--ref "$(REF)",)

release-npm-dry-run:
	@node "$(ROOT)/scripts/release/trigger-release.mjs" --dry-run --target npm $(if $(VERSION),--version "$(VERSION)",) $(if $(REF),--ref "$(REF)",)

release:
	@node "$(ROOT)/scripts/release/trigger-release.mjs" --target "$(TARGET)" $(if $(VERSION),--version "$(VERSION)",) $(if $(REF),--ref "$(REF)",)

release-python:
	@node "$(ROOT)/scripts/release/trigger-release.mjs" --target python $(if $(VERSION),--version "$(VERSION)",) $(if $(REF),--ref "$(REF)",)

release-npm:
	@node "$(ROOT)/scripts/release/trigger-release.mjs" --target npm $(if $(VERSION),--version "$(VERSION)",) $(if $(REF),--ref "$(REF)",)
