#!/bin/bash

# Build script for Flowsta Signing DNA v1.7
#
# v1.7 is v1.6 with two things more (a new DNA hash, so a new network):
#   - a Seal: a public record that an identity sealed something at a time,
#     showing neither what nor with whom, signed over a labeled statement and
#     carrying the writing device's certificate
#   - a record carried from v1.6 brings its original like any other, and the
#     proof inside an original that was itself a carried copy is checked too
#
# Prerequisites:
#   - hc CLI 0.7.1 (cargo install holochain_cli --version 0.7.1), reachable
#     as `hc-0.7` or named in $HC
#   - Rust 1.94 or newer with the wasm32 target (rust-toolchain.toml pins it)

set -e

echo "Building Flowsta Signing DNA v1.7"

if ! command -v ${HC:-hc-0.7} &> /dev/null; then
    echo "Error: Holochain CLI (hc) not found"
    echo "Install with: cargo install holochain_cli --version 0.7.1"
    exit 1
fi

mkdir -p workdir

echo "Building zomes..."
RUSTFLAGS='--cfg getrandom_backend="custom"' CARGO_TARGET_DIR=target \
    cargo build --release --target wasm32-unknown-unknown

echo "Copying WASM files..."
cp target/wasm32-unknown-unknown/release/signing_integrity.wasm workdir/
cp target/wasm32-unknown-unknown/release/signing_coordinator.wasm workdir/
cp dna.yaml workdir/
cp happ.yaml workdir/

echo "Packing DNA..."
${HC:-hc-0.7} dna pack workdir

echo "Packing hApp..."
${HC:-hc-0.7} app pack workdir

echo ""
echo "Build complete!"
echo "  - DNA: workdir/flowsta_signing_v1_7.dna"
echo "  - hApp: workdir/flowsta_signing_v1_7_happ.happ"
sha256sum workdir/flowsta_signing_v1_7_happ.happ
