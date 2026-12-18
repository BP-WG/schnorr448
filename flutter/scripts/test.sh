#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

detect_dart() {
    if [[ -n "${DART:-}" && -x "${DART}" ]]; then
        echo "${DART}"
        return 0
    fi
    if command -v dart >/dev/null 2>&1; then
        command -v dart
        return 0
    fi
    local cand
    for cand in \
        "/opt/homebrew/bin/dart" \
        "/opt/homebrew/share/flutter/bin/dart" \
        "/usr/local/bin/dart" \
        "${HOME}/development/flutter/bin/dart" \
        "${HOME}/flutter/bin/dart" \
        "${HOME}/fvm/default/bin/dart"
    do
        if [[ -x "${cand}" ]]; then
            echo "${cand}"
            return 0
        fi
    done
    echo "ERROR: 'dart' SDK not found on PATH or standard Flutter locations (set DART=/path/to/dart)." >&2
    exit 1
}

DART_BIN="$(detect_dart)"
export PATH="$(dirname "${DART_BIN}"):/opt/homebrew/bin:/usr/local/bin:${PATH}"

cd "${FLUTTER_DIR}"
echo "==> Resolving pub dependencies ($( "${DART_BIN}" --version ))..."
"${DART_BIN}" pub get

echo "==> Running dart analyze --fatal-infos..."
"${DART_BIN}" analyze --fatal-infos

echo "==> Running Schnorr448 Dart/Flutter native FFI tests (conformance + RFC 9496 + Schnorr/BIP-32 + MuSig2* + C ABI)..."
"${DART_BIN}" test -r expanded
