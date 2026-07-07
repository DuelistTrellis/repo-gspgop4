# Reproducible build/test container for the MeruDevTools host workspace.
# Builds the Rust workspace + ring -1 no_std VMM and runs the dragon test suite.
# (WPF GUI and WDK driver are Windows-only and built on windows-latest in CI.)
FROM rust:1.85-bookworm AS base

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv cmake ninja-build clang lld pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Bare-metal target + nightly for ring_minus1.
RUN rustup component add clippy rustfmt \
    && rustup toolchain install nightly --component rust-src \
    && rustup target add x86_64-unknown-none --toolchain nightly

WORKDIR /src
COPY . .

# Host workspace: clippy gate + tests.
RUN cargo clippy --workspace --all-targets -- -D warnings \
    && cargo test --workspace

# ring -1 VMM (out-of-workspace, custom target).
RUN cd engines/sandbox/crates/ring_minus1 \
    && cargo +nightly build --release --target x86_64-unknown-none

# dragon Python analysis tests.
RUN python3 -m pip install --break-system-packages --no-cache-dir pytest pyyaml \
    && python3 -m pytest tests/python -q

CMD ["/bin/bash"]
