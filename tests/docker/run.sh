#!/usr/bin/env bash
# Docker verification for the current XProxy v3 implementation.
#
# Topology:
#   hub -> edge1 -> edge2 -> target (nginx)
#
# Assertions:
#   1. baseline:        unique target body is reachable from the host
#   2. SOCKS5:          curl --socks5-hostname via hub reaches target
#   3. forward local:   curl hub's local listener reaches target
#   4. forward remote:  curl edge2's remote listener reaches target
#   5. file push:       unique hub-side file reaches edge2 with matching sha256
#   6. file pull:       unique edge2-side file reaches hub with matching sha256
#
# Usage:
#   bash tests/docker/run.sh
#   KEEP=1 bash tests/docker/run.sh   # keep the compose project for debugging
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

COMPOSE="${COMPOSE:-docker compose}"
KEEP="${KEEP:-0}"

TARGET_HOST_PORT="${TARGET_HOST_PORT:-28080}"
SOCKS_PORT="${SOCKS_PORT:-21080}"
LOCAL_PORT="${LOCAL_PORT:-28081}"
REMOTE_PORT="${REMOTE_PORT:-28082}"
EDGE1_PORT="${EDGE1_PORT:-29999}"
TARGET_IP="172.28.0.10"
TARGET_CONTAINER_PORT="80"

TMP_DIR="$PWD/.tmp"
RUN_ID="$(date +%s%N)-${RANDOM}"
EXPECTED="xproxy-target-${RUN_ID}"

export TARGET_HOST_PORT SOCKS_PORT LOCAL_PORT REMOTE_PORT EDGE1_PORT

pass=0
fail=0

log() { printf '%s\n' "$*"; }

cleanup() {
  local code=$?
  trap - EXIT
  if (( code != 0 )); then
    log "==> Compose logs"
    $COMPOSE logs --no-color 2>/dev/null | tail -250 | sed 's/^/    /' || true
  fi
  if [[ "$KEEP" != "1" ]]; then
    $COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$TMP_DIR"
  fi
  exit "$code"
}
trap cleanup EXIT

wait_log() {
  local service="$1"
  local needle="$2"
  local tries="${3:-60}"
  local i
  for ((i = 0; i < tries; i++)); do
    if $COMPOSE logs --no-color --no-log-prefix "$service" 2>/dev/null | grep -Fq "$needle"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

check_http() {
  local name="$1"
  local url="$2"
  local body
  if body=$(curl -fsS --max-time 15 "$url" 2>/tmp/xproxy-docker-curl.err) && [[ "$body" == *"$EXPECTED"* ]]; then
    pass=$((pass + 1))
    log "PASS ${name}"
  else
    fail=$((fail + 1))
    log "FAIL ${name} (${url})"
    sed 's/^/    /' /tmp/xproxy-docker-curl.err 2>/dev/null || true
  fi
}

check_socks() {
  local name="$1"
  local body
  # The SOCKS listener binds 127.0.0.1 inside the hub container, so probe it
  # from that network namespace rather than through Docker's host port mapping.
  if body=$($COMPOSE exec -T hub curl -fsS --max-time 15 --socks5-hostname "127.0.0.1:${SOCKS_PORT}" "http://${TARGET_IP}:${TARGET_CONTAINER_PORT}/" 2>/tmp/xproxy-docker-curl.err) && [[ "$body" == *"$EXPECTED"* ]]; then
    pass=$((pass + 1))
    log "PASS ${name}"
  else
    fail=$((fail + 1))
    log "FAIL ${name} (hub-container socks5 127.0.0.1:${SOCKS_PORT} -> ${TARGET_IP}:${TARGET_CONTAINER_PORT})"
    sed 's/^/    /' /tmp/xproxy-docker-curl.err 2>/dev/null || true
  fi
}

check_hash() {
  local name="$1"
  local service="$2"
  local path="$3"
  local expected="$4"
  local tries="${5:-45}"
  local i got
  for ((i = 0; i < tries; i++)); do
    got=$($COMPOSE exec -T "$service" sha256sum "$path" 2>/dev/null | awk '{print $1}')
    if [[ "$got" == "$expected" ]]; then
      pass=$((pass + 1))
      log "PASS ${name}"
      return 0
    fi
    sleep 1
  done
  fail=$((fail + 1))
  log "FAIL ${name} (${service}:${path} sha256=${got:-<missing>} expected=${expected})"
  $COMPOSE exec -T "$service" ls -l "$path" 2>/dev/null | sed 's/^/    /' || true
  return 1
}

wait_hub_ready() {
  local i logs
  for ((i = 0; i < 90; i++)); do
    logs=$($COMPOSE logs --no-color --no-log-prefix hub 2>/dev/null || true)
    if grep -q '"ok":false' <<<"$logs"; then
      log "==> hub reported a failure"
      printf '%s\n' "$logs" | sed 's/^/    /'
      return 1
    fi
    if grep -q '"cmd":"file pull"' <<<"$logs" &&
      grep -Fq "\"event\":\"ready\",\"data\":{\"listen\":\"127.0.0.1:${SOCKS_PORT}\"}" <<<"$logs" &&
      grep -Fq "\"event\":\"ready\",\"data\":{\"listen\":\"0.0.0.0:${LOCAL_PORT}\"}" <<<"$logs" &&
      grep -Fq "\"event\":\"ready\",\"data\":{\"listen\":\"0.0.0.0:${REMOTE_PORT}\"}" <<<"$logs"; then
      return 0
    fi
    sleep 1
  done
  log "==> timed out waiting for the hub batch to finish"
  printf '%s\n' "$logs" | sed 's/^/    /'
  return 1
}

rm -rf "$TMP_DIR"
mkdir -p "$TMP_DIR"
cat > "$TMP_DIR/index.html" <<EOF
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>${EXPECTED}</title></head>
<body>${EXPECTED}</body>
</html>
EOF
head -c 262144 /dev/urandom > "$TMP_DIR/push-source.bin"
head -c 262144 /dev/urandom > "$TMP_DIR/pull-source.bin"
PUSH_SHA=$(sha256sum "$TMP_DIR/push-source.bin" | awk '{print $1}')
PULL_SHA=$(sha256sum "$TMP_DIR/pull-source.bin" | awk '{print $1}')

log "==> Resetting previous compose project"
$COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true

log "==> Building xproxy image"
if ! $COMPOSE build; then
  log "FAIL build"
  exit 1
fi

log "==> Starting target and edge1"
$COMPOSE up -d target edge1 || exit 1
if ! wait_log target "ready for start up" 60; then
  log "FAIL target did not report readiness"
  exit 1
fi
if ! wait_log edge1 "edge listening for hub / child edges" 60; then
  log "FAIL edge1 listener did not report readiness"
  exit 1
fi

log "==> Starting hub (waits for 2 nodes)"
$COMPOSE up -d hub || exit 1

log "==> Starting edge2 (connects to edge1)"
$COMPOSE up -d edge2 || exit 1

log "==> Waiting for the hub batch (wait 2, node=edge@edge1:9999)"
if ! wait_hub_ready; then
  exit 1
fi

log "==> Hub JSONL results"
$COMPOSE logs --no-color --no-log-prefix hub 2>/dev/null | grep '"type":"result"' | tail -20 | sed 's/^/    /' || true

log "==> Assertions"
check_http "target baseline" "http://127.0.0.1:${TARGET_HOST_PORT}/"
check_socks "SOCKS5 through two hops"
check_http "forward local through two hops" "http://127.0.0.1:${LOCAL_PORT}/"
check_http "forward remote through two hops" "http://127.0.0.1:${REMOTE_PORT}/"

check_hash "file push through two hops" edge2 /tmp/xproxy-push.bin "$PUSH_SHA"
check_hash "file pull through two hops" hub /tmp/xproxy-pull.bin "$PULL_SHA"

log ""
log "==> ${pass} passed, ${fail} failed"
if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
