#!/usr/bin/env bash
# Reproducible release build for XProxy (release hygiene, design §8).
#
# Builds the release binary with rustc `--remap-path-prefix` mappings so the
# produced artifacts never embed local absolute paths:
#
#   <repo root>      ->  /xproxy-src
#   <cargo home>     ->  /cargo-home
#
# Both roots are computed dynamically (this script may run from a developer
# checkout, a CI checkout or a container build); no user name, home directory
# or CI-specific path is ever hardcoded. `/rustc/...` paths from the
# precompiled std still appear and are expected — they identify no machine.
# This adds no stripping/obfuscation beyond what profile.release already
# does; it only relabels path strings at compile time.
#
# Usage:
#   scripts/release-build.sh [target]        # default: x86_64-unknown-linux-musl
#
# Uses `cargo zigbuild` when installed (the release workflow's cross path)
# and falls back to plain `cargo build` otherwise (self-contained musl
# targets link statically with the host cc). After building, the artifact
# is checked: a leak of the workspace or cargo-home path (or any /home/<user>
# path) fails the build.
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TARGET="${1:-x86_64-unknown-linux-musl}"
# Isolated target dirs keep concurrent builds (or containers) from
# contending on the shared target/.package-cache lock.
TARGET_DIR="${CARGO_TARGET_DIR:-target}"

# Resolve CARGO_HOME exactly the way cargo does (its own default is
# $HOME/.cargo), and keep the mapping stable under symlinks.
if [[ -n "${CARGO_HOME:-}" ]]; then
    CARGO_HOME_RESOLVED="$(cd -- "${CARGO_HOME}" && pwd -P)"
else
    CARGO_HOME_RESOLVED="$(cd -- "${HOME:-/root}/.cargo" && pwd -P)"
fi

REMAP_FLAGS=(
    "--remap-path-prefix=${REPO_ROOT}=/xproxy-src"
    "--remap-path-prefix=${CARGO_HOME_RESOLVED}=/cargo-home"
)

# Resolve the cargo binary without hardcoding any environment: PATH first
# (CI), then the conventional bin inside the dynamic CARGO_HOME (local
# setups where ~/.cargo/bin is not on PATH).
if command -v cargo >/dev/null 2>&1; then
    CARGO_BIN="cargo"
elif [[ -x "${CARGO_HOME_RESOLVED}/bin/cargo" ]]; then
    CARGO_BIN="${CARGO_HOME_RESOLVED}/bin/cargo"
    PATH="${CARGO_HOME_RESOLVED}/bin:${PATH}"
    export PATH
else
    echo "FAIL: cargo not found on PATH or in ${CARGO_HOME_RESOLVED}/bin" >&2
    exit 1
fi

# Append to (not overwrite) anything the caller requested, so extra flags
# from CI or the environment keep working.
export RUSTFLAGS="${RUSTFLAGS:-} ${REMAP_FLAGS[*]}"

echo "==> release build: target=${TARGET}"
echo "    workspace remap: ${REPO_ROOT} -> /xproxy-src"
echo "    cargo-home remap: ${CARGO_HOME_RESOLVED} -> /cargo-home"

if command -v cargo-zigbuild >/dev/null 2>&1; then
    "${CARGO_BIN}" zigbuild --release --target "${TARGET}"
else
    # The musl targets are self-contained: no external musl toolchain is
    # needed, cc only drives the final static link.
    "${CARGO_BIN}" build --release --target "${TARGET}"
fi

BIN="${TARGET_DIR}/${TARGET}/release/xproxy"
if [[ ! -x "${BIN}" ]]; then
    echo "FAIL: expected artifact ${BIN} not found" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Path hygiene gate: nothing machine-identifying may remain. Generic
# remapped (/xproxy-src, /cargo-home) and toolchain (/rustc/...) paths are
# expected and fine.
# ---------------------------------------------------------------------------
leaks=0
echo "==> path hygiene check on ${BIN}"
for bad in "${REPO_ROOT}" "${CARGO_HOME_RESOLVED}"; do
    if strings "${BIN}" | grep -Fq -- "${bad}"; then
        echo "FAIL: local path leaked into the binary: ${bad}" >&2
        leaks=1
    fi
done
if strings "${BIN}" | grep -Eq '/home/[A-Za-z0-9_.-]+/'; then
    echo "FAIL: a /home/<user> path leaked into the binary:" >&2
    strings "${BIN}" | grep -E '/home/[A-Za-z0-9_.-]+/' | sort -u | head -5 >&2
    leaks=1
fi
if [[ "${leaks}" -ne 0 ]]; then
    exit 1
fi
echo "PASS: no workspace, cargo-registry or /home/<user> paths in the binary"

echo "==> xproxy version"
"${BIN}" version

echo "==> static link check"
if readelf -l "${BIN}" 2>/dev/null | grep -q '\[Requesting program interpreter'; then
    echo "FAIL: dynamic program interpreter present" >&2
    exit 1
fi
if readelf -d "${BIN}" 2>/dev/null | grep -q 'NEEDED'; then
    echo "FAIL: dynamic NEEDED dependencies present" >&2
    exit 1
fi
echo "PASS: artifact is static"
