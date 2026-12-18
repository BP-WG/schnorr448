#!/usr/bin/env bash
# Cross-compile zero-libc native `libschnorr448` binaries across all 12 Flutter/Dart
# target architectures (Android, iOS, macOS, Linux, Windows) via Zig and stage a
# symlink-free `pub.dev`-ready package that requires no Zig compiler on consumer machines.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FLUTTER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${FLUTTER_DIR}/.." && pwd)"

ZIG_BIN="${ZIG:-zig}"
OPTIMIZE="${SCHNORR448_ZIG_OPTIMIZE:-ReleaseFast}"
VERSION="0.2.0"
HOST_ONLY=0
SKIP_VERIFY=0
OUT_DIR="${FLUTTER_DIR}/dist/schnorr448"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --out-dir|-o)
            OUT_DIR="$2"
            shift 2
            ;;
        --host-only)
            HOST_ONLY=1
            shift
            ;;
        --skip-verify)
            SKIP_VERIFY=1
            shift
            ;;
        -h|--help)
            cat <<'EOF'
Usage: ./flutter/scripts/package.sh [options]

Options:
  --version <ver>   Package version written to staged pubspec.yaml (default: 0.2.0)
  --out-dir <dir>   Output directory for pub.dev bundle (default: flutter/dist/schnorr448)
  --host-only       Only compile the host desktop target (fast local verification)
  --skip-verify     Skip `ZIG=/nonexistent dart test` verification
EOF
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! command -v "${ZIG_BIN}" >/dev/null 2>&1; then
    echo "error: '${ZIG_BIN}' not found on PATH (set ZIG=/path/to/zig)" >&2
    exit 1
fi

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
    return 1
}

PROTO_C_API="${REPO_ROOT}/src/c_api.zig"
DECAF_ROOT="${REPO_ROOT}/deps/decaf448.zig"
DECAF_ROOT_ZIG="${DECAF_ROOT}/src/root.zig"

if [[ ! -f "${PROTO_C_API}" || ! -f "${DECAF_ROOT_ZIG}" ]]; then
    echo "error: missing Zig sources in ${REPO_ROOT} (run 'git submodule update --init --recursive')" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/schnorr448-flutter-pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

export ZIG_LOCAL_CACHE_DIR="${WORK_DIR}/zig-local-cache"
export ZIG_GLOBAL_CACHE_DIR="${WORK_DIR}/zig-global-cache"

# Format: "<variant-id>|<zig-target-triple>|<link-kind>|<out-filename>|<use_pic>|<allow_undef>"
ALL_TARGETS=(
    "macos-arm64|aarch64-macos.14.0|dynamic|libschnorr448.dylib|1|0"
    "macos-x64|x86_64-macos.14.0|dynamic|libschnorr448.dylib|1|0"
    "ios-arm64|aarch64-ios.16.0-none|static|libschnorr448.a|1|0"
    "ios-arm64-simulator|aarch64-ios.16.0-simulator|dynamic|libschnorr448.dylib|1|1"
    "ios-x64-simulator|x86_64-ios.16.0-simulator|dynamic|libschnorr448.dylib|1|1"
    "android-arm64|aarch64-linux-android|dynamic|libschnorr448.so|1|0"
    "android-arm|arm-linux-androideabi|dynamic|libschnorr448.so|1|0"
    "android-x64|x86_64-linux-android|dynamic|libschnorr448.so|1|0"
    "linux-x64|x86_64-linux-gnu|dynamic|libschnorr448.so|1|0"
    "linux-arm64|aarch64-linux-gnu|dynamic|libschnorr448.so|1|0"
    "windows-x64|x86_64-windows-gnu|dynamic|schnorr448.dll|0|0"
    "windows-arm64|aarch64-windows-gnu|dynamic|schnorr448.dll|0|0"
)

if [[ "${HOST_ONLY}" -eq 1 ]]; then
    UNAME_S="$(uname -s)"
    UNAME_M="$(uname -m)"
    case "${UNAME_S}-${UNAME_M}" in
        Darwin-arm64)              TARGETS=("macos-arm64|aarch64-macos.14.0|dynamic|libschnorr448.dylib|1|0") ;;
        Darwin-x86_64)             TARGETS=("macos-x64|x86_64-macos.14.0|dynamic|libschnorr448.dylib|1|0") ;;
        Linux-x86_64)              TARGETS=("linux-x64|x86_64-linux-gnu|dynamic|libschnorr448.so|1|0") ;;
        Linux-aarch64|Linux-arm64) TARGETS=("linux-arm64|aarch64-linux-gnu|dynamic|libschnorr448.so|1|0") ;;
        *)
            echo "error: unsupported --host-only platform ${UNAME_S}-${UNAME_M}" >&2
            exit 1
            ;;
    esac
else
    TARGETS=("${ALL_TARGETS[@]}")
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/hook" "${OUT_DIR}/lib/src" "${OUT_DIR}/test/fixtures"

sed -E "s/^version:[[:space:]]*.*/version: ${VERSION}/" \
    "${FLUTTER_DIR}/pubspec.yaml" > "${OUT_DIR}/pubspec.yaml"

cp "${FLUTTER_DIR}/analysis_options.yaml" "${OUT_DIR}/analysis_options.yaml"
cp "${FLUTTER_DIR}/README.md" "${OUT_DIR}/README.md"
cp "${FLUTTER_DIR}/CHANGELOG.md" "${OUT_DIR}/CHANGELOG.md"
cp "${REPO_ROOT}/LICENSE" "${OUT_DIR}/LICENSE"
cp "${FLUTTER_DIR}/hook/build.dart" "${OUT_DIR}/hook/build.dart"
cp "${FLUTTER_DIR}/lib/schnorr448.dart" "${OUT_DIR}/lib/schnorr448.dart"
cp "${FLUTTER_DIR}"/lib/src/*.dart "${OUT_DIR}/lib/src/"
cp "${FLUTTER_DIR}"/test/*.dart "${OUT_DIR}/test/"
cp "${REPO_ROOT}/tests/profile.txt" "${OUT_DIR}/test/fixtures/profile.txt"
cp "${DECAF_ROOT}/tests/rfc9496.txt" "${OUT_DIR}/test/fixtures/rfc9496.txt"

for entry in "${TARGETS[@]}"; do
    IFS='|' read -r variant_id zig_triple link_kind out_name use_pic allow_undef <<< "${entry}"
    echo "==> Building ${out_name} (${link_kind}) for ${variant_id} (${zig_triple}, ${OPTIMIZE})..."

    variant_dir="${OUT_DIR}/prebuilt/${variant_id}"
    mkdir -p "${variant_dir}"

    mod_flags=("-O${OPTIMIZE}")
    if [[ "${link_kind}" != "static" ]]; then
        mod_flags+=("-fstrip")
    fi
    if [[ "${use_pic}" == "1" ]]; then
        mod_flags+=("-fPIC")
    fi
    mod_flags+=("-target" "${zig_triple}")

    root_extra=()
    if [[ "${allow_undef}" == "1" ]]; then
        root_extra+=("-fallow-shlib-undefined")
    fi

    "${ZIG_BIN}" build-lib \
        "-${link_kind}" \
        "${mod_flags[@]}" \
        ${root_extra[@]+"${root_extra[@]}"} \
        "-femit-bin=${variant_dir}/${out_name}" \
        --dep decaf448 \
        "-Mroot=${PROTO_C_API}" \
        "${mod_flags[@]}" \
        "-Mdecaf448=${DECAF_ROOT_ZIG}"

    rm -f "${variant_dir}"/*.o "${variant_dir}"/*.a.o "${variant_dir}"/*.lib "${variant_dir}"/*.pdb
done

echo "==> Staged standalone pub.dev package at: ${OUT_DIR} (version ${VERSION})"

if [[ "${SKIP_VERIFY}" -eq 0 ]] && DART_BIN="$(detect_dart)"; then
    echo "==> Verifying staged package with ZIG=/nonexistent (prebuilt decaf448 + schnorr448 CodeAssets)..."
    DECAF_PREBUILT_DIR="${WORK_DIR}/decaf448-prebuilt"
    "${DECAF_ROOT}/flutter/scripts/package.sh" --version "${VERSION}" --host-only --skip-verify --out-dir "${DECAF_PREBUILT_DIR}"

    VERIFY_DIR="${WORK_DIR}/pub-verify"
    cp -R "${OUT_DIR}" "${VERIFY_DIR}"
    cat > "${VERIFY_DIR}/pubspec_overrides.yaml" <<'EOF'
dependency_overrides:
  decaf448:
    path: ../decaf448-prebuilt
EOF
    (
        cd "${VERIFY_DIR}"
        ZIG=/nonexistent \
            DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" \
            SCHNORR448_LIB_DIR="" SCHNORR448_LIB_PATH="" \
            "${DART_BIN}" pub get
        "${DART_BIN}" analyze --fatal-infos
        ZIG=/nonexistent \
            DECAF448_LIB_DIR="" DECAF448_LIB_PATH="" \
            SCHNORR448_LIB_DIR="" SCHNORR448_LIB_PATH="" \
            "${DART_BIN}" test -r expanded
    )
fi

echo "==> Done! Ready to publish '${OUT_DIR}' with 'dart pub publish' (version ${VERSION})."
