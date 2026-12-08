#!/usr/bin/env bash
# Сборка EZP (Rust) для Linux/macOS: CLI + библиотеки; GUI — если есть webkit2gtk (Linux).
#   ./build.sh          # CLI
#   ./build.sh --gui    # ещё и GUI (нужны libwebkit2gtk-4.1-dev, libgtk-3-dev и т. п.)
set -euo pipefail
cd "$(dirname "$0")"

command -v cargo >/dev/null || { echo "Нужен Rust: https://rustup.rs"; exit 1; }

echo "== cargo build --release (esign-core, esign-pdf, esign-cli)"
cargo build --release

if [ "${1:-}" = "--gui" ]; then
  cargo tauri --version >/dev/null 2>&1 || cargo install tauri-cli --version "^2" --locked
  echo "== cargo tauri build (esign-gui)"
  (cd crates/esign-gui && cargo tauri build)
fi

mkdir -p dist
cp -f target/release/esign dist/esign
echo "Готово: dist/esign"
