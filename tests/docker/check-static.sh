#!/usr/bin/env bash
# Verify that the binary shipped by the Docker release image is static.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

IMAGE="${1:-xproxy-docker-test-edge1:latest}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/xproxy-static-check.XXXXXX")"
CID=""

cleanup() {
  if [[ -n "$CID" ]]; then
    docker rm -f "$CID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "==> Image: ${IMAGE}"
timeout 20s docker image inspect "$IMAGE" >/dev/null
CID="$(docker create "$IMAGE")"
docker cp "${CID}:/usr/local/bin/xproxy" "${TMP_DIR}/xproxy" >/dev/null
BIN="${TMP_DIR}/xproxy"

echo "==> xproxy version"
timeout 10s docker run --rm "$IMAGE" version

if command -v file >/dev/null 2>&1; then
  echo "==> file"
  file "$BIN"
else
  echo "==> file: unavailable; using readelf/ldd"
fi

echo "==> readelf -h"
readelf -h "$BIN" | sed -n '1,20p'

echo "==> program headers"
if readelf -l "$BIN" | grep -q '\[Requesting program interpreter'; then
  echo "FAIL: binary has a dynamic program interpreter"
  readelf -l "$BIN" | grep -A1 '\[Requesting program interpreter' || true
  exit 1
fi
echo "PASS: no dynamic program interpreter"

echo "==> dynamic section"
if readelf -d "$BIN" 2>/dev/null | grep -q 'NEEDED'; then
  echo "FAIL: binary has dynamic dependencies"
  readelf -d "$BIN" | grep 'NEEDED' || true
  exit 1
fi
echo "PASS: no NEEDED dynamic dependencies"

echo "==> ldd"
LDD_OUT="$(ldd "$BIN" 2>&1 || true)"
printf '%s\n' "$LDD_OUT"
if ! grep -Eq 'not a dynamic executable|statically linked' <<<"$LDD_OUT"; then
  echo "FAIL: ldd did not report a static binary"
  exit 1
fi

echo "==> path hygiene: no local source paths"
# Release hygiene (see scripts/release-build.sh): binaries must not embed
# machine-identifying paths. Remapped/generic paths (/xproxy-src,
# /cargo-home, /rustc/...) are fine; any /home/<user> path is a leak, plus
# any absolute prefixes passed via PATH_LEAK_PREFIXES (space-separated) —
# e.g. the host workspace and cargo roots when checking a locally linked
# artifact.
leak_hit=0
while IFS= read -r line; do
  [[ -n "$line" ]] || continue
  echo "FAIL: local path in binary: ${line}" >&2
  leak_hit=1
done < <(strings "$BIN" | grep -E '/home/[A-Za-z0-9_.-]+/' || true)
for prefix in ${PATH_LEAK_PREFIXES:-}; do
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    echo "FAIL: local path in binary: ${line}" >&2
    leak_hit=1
  done < <(strings "$BIN" | grep -F -- "${prefix}" || true)
done
if [[ "${leak_hit}" -ne 0 ]]; then
  exit 1
fi
echo "PASS: no /home/<user> or configured local paths in the binary"

echo "PASS: artifact is static"
