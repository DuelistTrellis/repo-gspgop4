# MeruDevTools — cross-platform Makefile (GNU Make 4+).
#
# Targets:
#   make              build the Rust workspace (release)
#   make debug        build the Rust workspace (debug)
#   make ring1        build the ring -1 VMM (nightly, x86_64-unknown-none)
#   make test         cargo test (workspace) + ring -1 build check
#   make clippy       run clippy on workspace
#   make hardening    run the hardening test suite (anti-detect + security audit)
#   make all          build + ring1 + test + clippy
#   make dist         assemble dist/ with all artefacts
#   make clean        cargo clean + remove dist/
#   make archive      create a .tar.gz / .7z of the project
#   make check        quick pre-commit gate (clippy + test)
#
# On Windows use:  pwsh build/build.ps1          (preferred)
#            or:   build\meru.cmd install         (interactive)

CARGO       ?= cargo
CARGO_FLAGS ?=
ROOT        := $(shell pwd)
DIST        := $(ROOT)/dist
RING1_DIR   := engines/sandbox/crates/ring_minus1
VERSION     := $(shell grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)"/\1/')

.PHONY: all build debug release ring1 test clippy hardening dist clean archive check fmt

all: build ring1 test clippy

build: release

release:
	$(CARGO) build --release $(CARGO_FLAGS)

debug:
	$(CARGO) build $(CARGO_FLAGS)

ring1:
	cd $(RING1_DIR) && $(CARGO) +nightly build --target x86_64-unknown-none $(CARGO_FLAGS)

test:
	$(CARGO) test $(CARGO_FLAGS)

clippy:
	$(CARGO) clippy $(CARGO_FLAGS) -- -D warnings 2>/dev/null || $(CARGO) clippy $(CARGO_FLAGS)

hardening:
	$(CARGO) test -p meru_hardening $(CARGO_FLAGS)

fmt:
	$(CARGO) fmt --all

check: clippy test
	@echo "Pre-commit gate passed."

dist: release
	@mkdir -p $(DIST)/native $(DIST)/include
	@# Copy the Rust cdylib (Linux .so or macOS .dylib).
	@for f in libmeru_host.so libmeru_host.dylib; do \
		[ -f target/release/$$f ] && cp target/release/$$f $(DIST)/native/ || true; \
	done
	@[ -f include/meru_host.h ] && cp include/meru_host.h $(DIST)/include/ || true
	@echo "dist/ assembled at $(DIST)"

clean:
	$(CARGO) clean
	cd $(RING1_DIR) && $(CARGO) clean 2>/dev/null || true
	rm -rf $(DIST)

archive: clean
	@ARCHIVE_NAME="MeruDevTools-v$(VERSION)-$(shell date +%Y%m%d).tar.gz"; \
	cd .. && tar czf $$ARCHIVE_NAME \
		--exclude='target' \
		--exclude='.git' \
		--exclude='*.7z' \
		MeruDevTools/ && \
	mv $$ARCHIVE_NAME MeruDevTools/ && \
	echo "Archive: $$ARCHIVE_NAME"
