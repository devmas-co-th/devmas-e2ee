#!/usr/bin/env bash
set -euo pipefail

echo "rustc:     $(rustc --version)"
echo "cargo:     $(cargo --version)"
echo "rustup:    $(rustup --version)"
echo "wasm-pack: $(wasm-pack --version)"
echo

echo "Installed WASM targets:"
rustup target list --installed | grep wasm || true

echo
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
wasm-pack build --target web

echo
echo "E2EE WASM development environment is ready."
