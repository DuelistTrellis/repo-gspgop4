#!/usr/bin/env bash
# ===========================================================================
#  build.sh — unified build for MeruDevTools on Linux / macOS.
#
#  Usage:
#    ./build.sh                 # build everything (Rust workspace + ring -1)
#    ./build.sh --test          # build + run all tests
#    ./build.sh --dist          # build + assemble dist/
#    ./build.sh --all           # build + test + clippy + dist
#    ./build.sh --clean         # remove all build artefacts
#    ./build.sh --check         # quick pre-commit gate (clippy + test)
#    ./build.sh --hardening     # run anti-detect + security audit tests only
#
#  Environment:
#    CARGO          override cargo binary (default: cargo)
#    CARGO_FLAGS    extra flags passed to every cargo invocation
#    MERU_DIST      override dist output dir (default: ./dist)
# ===========================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CARGO="${CARGO:-cargo}"
FLAGS="${CARGO_FLAGS:-}"
DIST="${MERU_DIST:-$SCRIPT_DIR/dist}"
RING1_DIR="engines/sandbox/crates/ring_minus1"
VERSION=$(grep '^version' Cargo.toml | head -1 | sed 's/.*"\(.*\)"/\1/')

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}== $* ==${NC}"; }
ok()    { echo -e "${GREEN}$*${NC}"; }
fail()  { echo -e "${RED}FAILED: $*${NC}"; exit 1; }

# ── Steps ──────────────────────────────────────────────────────────────────

step_build() {
    info "[1/4] Rust workspace (cargo build --release)"
    $CARGO build --release $FLAGS || fail "cargo build"

    info "[2/4] ring -1 VMM (nightly, x86_64-unknown-none)"
    (cd "$RING1_DIR" && $CARGO +nightly build --target x86_64-unknown-none $FLAGS) \
        || fail "ring_minus1 build"

    ok "Build OK."
}

step_test() {
    info "Running workspace tests"
    $CARGO test $FLAGS || fail "cargo test"

    info "Running hardening suite"
    $CARGO test -p meru_hardening $FLAGS || fail "hardening tests"

    ok "All tests passed."
}

step_clippy() {
    info "Running clippy"
    $CARGO clippy $FLAGS 2>&1 || true
    ok "Clippy done."
}

step_dist() {
    info "[3/4] Assembling dist/"
    rm -rf "$DIST"
    mkdir -p "$DIST/native" "$DIST/include"

    # Rust cdylib
    for f in libmeru_host.so libmeru_host.dylib meru_host.dll; do
        [ -f "target/release/$f" ] && cp "target/release/$f" "$DIST/native/"
    done

    # C header
    [ -f include/meru_host.h ] && cp include/meru_host.h "$DIST/include/"

    # ring -1 VMM binary (if built)
    for f in "$RING1_DIR/target/x86_64-unknown-none/debug/ring_minus1" \
             "$RING1_DIR/target/x86_64-unknown-none/release/ring_minus1"; do
        [ -f "$f" ] && cp "$f" "$DIST/native/meru_vmm.bin"
    done

    # WPF GUI resources (for Windows assembly on the stend)
    if [ -d apps/gui-wpf ]; then
        mkdir -p "$DIST/gui-wpf"
        cp -r apps/gui-wpf/Resources "$DIST/gui-wpf/" 2>/dev/null || true
        cp apps/gui-wpf/*.cs "$DIST/gui-wpf/" 2>/dev/null || true
        cp apps/gui-wpf/*.xaml "$DIST/gui-wpf/" 2>/dev/null || true
    fi

    info "[4/4] dist/ assembled at $DIST"
    echo ""
    echo "Contents:"
    find "$DIST" -type f | sort | sed "s|$DIST/|  |"
    ok "Done."
}

step_clean() {
    info "Cleaning all build outputs"
    $CARGO clean 2>/dev/null || true
    (cd "$RING1_DIR" && $CARGO clean 2>/dev/null) || true
    rm -rf "$DIST"
    ok "Clean."
}

step_archive() {
    local name="MeruDevTools-v${VERSION}-$(date +%Y%m%d).tar.gz"
    info "Creating archive: $name"
    cd ..
    tar czf "$name" \
        --exclude='target' \
        --exclude='.git' \
        --exclude='*.7z' \
        --exclude='dist' \
        MeruDevTools/
    mv "$name" MeruDevTools/
    cd MeruDevTools
    ok "Archive: $name ($(du -h "$name" | cut -f1))"
}

# ── CLI dispatch ───────────────────────────────────────────────────────────

case "${1:-build}" in
    --all)
        step_build
        step_test
        step_clippy
        step_dist
        ;;
    --test | -t)
        step_build
        step_test
        ;;
    --dist | -d)
        step_build
        step_dist
        ;;
    --check | -c)
        step_clippy
        step_test
        ;;
    --clean)
        step_clean
        ;;
    --hardening | -H)
        step_test
        ;;
    --archive | -a)
        step_clean
        step_archive
        ;;
    build | --build | -b | "")
        step_build
        ;;
    *)
        echo "Usage: $0 [--all|--test|--dist|--check|--clean|--hardening|--archive]"
        exit 1
        ;;
esac
