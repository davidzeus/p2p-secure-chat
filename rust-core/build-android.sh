#!/usr/bin/env bash
set -euo pipefail

# Script de compilación cruzada para Android (arm64-v8a) y generación de bindings Kotlin UniFFI.
# Requisitos previos:
#   1. rustup target add aarch64-linux-android
#   2. cargo install cargo-ndk
#   3. ANDROID_NDK_HOME configurado (ej. ~/Android/Sdk/ndk/26.3.11579264)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ANDROID_APP_DIR="${PROJECT_ROOT}/android-app/app"
JNILIBS_DIR="${ANDROID_APP_DIR}/src/main/jniLibs"
KOTLIN_OUT_DIR="${ANDROID_APP_DIR}/src/main/java"

cd "${SCRIPT_DIR}"

echo "[1/4] Verificando target aarch64-linux-android..."
rustup target add aarch64-linux-android >/dev/null 2>&1 || true

echo "[2/4] Compilando librería nativa Rust con cargo-ndk (arm64-v8a)..."
cargo ndk -t arm64-v8a -o "${JNILIBS_DIR}" build --release

SO_PATH="${JNILIBS_DIR}/arm64-v8a/libp2p_secure_chat_core.so"
if [[ ! -f "${SO_PATH}" ]]; then
    echo "ERROR: No se encontró ${SO_PATH}" >&2
    exit 1
fi

echo "[3/4] Generando bindings Kotlin con uniffi-bindgen..."
cargo run --bin uniffi-bindgen -- generate \
    --library "${SO_PATH}" \
    --language kotlin \
    --out-dir "${KOTLIN_OUT_DIR}"

echo "[4/4] Limpiando símbolos innecesarios y verificando salida..."
ls -lh "${SO_PATH}"
echo "Bindings Kotlin generados en: ${KOTLIN_OUT_DIR}/uniffi/p2p_secure_chat_core/"
echo "Compilación completada con éxito."
