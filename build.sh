#!/usr/bin/env bash
# Compila proxy-manager (Rust) automaticamente.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

if ! command -v cargo >/dev/null 2>&1 && [[ -x "$HOME/.cargo/bin/cargo" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

if ! command -v cargo >/dev/null 2>&1; then
    echo "Rust/Cargo no esta instalado. Instalando rustup (perfil minimal)..."
    command -v curl >/dev/null 2>&1 || {
        echo "Falta curl para instalar rustup. Instalalo con: sudo dnf install curl" >&2
        exit 1
    }
    curl -q --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
        sh -s -- -y --profile minimal --no-modify-path
    export PATH="$HOME/.cargo/bin:$PATH"
fi

echo "Compilando proxy-manager (release)..."
cargo build --release

cp -f target/release/proxy-manager "$DIR/proxy-manager"
chmod 0755 "$DIR/proxy-manager"

echo
echo "Compilado correctamente: $DIR/proxy-manager"
if [[ "${1:-}" == "--install" ]]; then
    install -m 0755 "$DIR/proxy-manager" /usr/local/bin/proxy-manager
    echo "Instalado en /usr/local/bin/proxy-manager"
fi
