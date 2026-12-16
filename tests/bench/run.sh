#!/usr/bin/env bash
set -u

BIN="${1:?usage: run.sh <release-binary> [mode tcp|ws] [hops 1|2] [runs] [mib]}"
MODE="${2:-tcp}"
HOPS="${3:-1}"
RUNS="${4:-3}"
MIB="${5:-64}"

case "$MODE" in
tcp | ws) ;;
*)
    echo "unknown mode: $MODE (want tcp|ws)" >&2
    exit 2
    ;;
esac
case "$HOPS" in
1 | 2) ;;
*)
    echo "unknown hops: $HOPS (want 1|2)" >&2
    exit 2
    ;;
esac
[ -x "$BIN" ] || {
    echo "binary not executable: $BIN" >&2
    exit 2
}

HERE="$(cd "$(dirname "$0")" && pwd)"
BASE_PORT="${BENCH_PORT:-43100}"
HPORT=$((BASE_PORT))
E1PORT=$((BASE_PORT + 1))
SPORT=$((BASE_PORT + 2))
SINKPORT=$((BASE_PORT + 3))

TMPDIR_RUN="$(mktemp -d "${TMPDIR:-/tmp}/xproxy-bench.XXXXXX")"
FIFO="$TMPDIR_RUN/hub.stdin"
mkfifo "$FIFO"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null
    done
    exec 9>&- 2>/dev/null
    wait 2>/dev/null
    rm -rf "$TMPDIR_RUN"
}
trap cleanup EXIT
trap 'exit 2' INT TERM

TFLAG=""
[ "$MODE" = "ws" ] && TFLAG="--transport ws"

failures=0

echo "bench: binary=$BIN mode=$MODE hops=$HOPS runs=$RUNS payload=${MIB}MiB"
for run in $(seq 1 "$RUNS"); do
    python3 "$HERE/sink.py" "$SINKPORT" "$MIB" >"$TMPDIR_RUN/sink.log" 2>&1 &
    PIDS+=("$!")
    sleep 0.3

    hub_args=()
    if [ "$HOPS" = "2" ]; then
        hub_args=(hub --connect "127.0.0.1:$E1PORT" --passwd benchpw $TFLAG --json)
    else
        hub_args=(hub --listen "127.0.0.1:$HPORT" --passwd benchpw $TFLAG --json)
    fi
    hub_args+=("--wait=$HOPS" --wait-timeout 30s "--edge=$HOPS" "--socks=$SPORT" --stay)
    if [ "$HOPS" = "2" ]; then
        "$BIN" edge --listen "127.0.0.1:$E1PORT" --passwd benchpw $TFLAG \
            >"$TMPDIR_RUN/edge1.log" 2>&1 &
        PIDS+=("$!")
    fi

    "$BIN" "${hub_args[@]}" <"$FIFO" >"$TMPDIR_RUN/hub.out" 2>"$TMPDIR_RUN/hub.err" &
    PIDS+=("$!")
    exec 9>"$FIFO"

    if [ "$HOPS" = "1" ]; then
        "$BIN" edge --connect "127.0.0.1:$HPORT" --passwd benchpw $TFLAG \
            >"$TMPDIR_RUN/edge.log" 2>&1 &
        PIDS+=("$!")
    fi

    if [ "$HOPS" = "2" ]; then
        sleep 0.3
        "$BIN" edge --connect "127.0.0.1:$E1PORT" --passwd benchpw $TFLAG \
            >"$TMPDIR_RUN/edge2.log" 2>&1 &
        PIDS+=("$!")
    fi

    ready=0
    for _ in $(seq 1 "${BENCH_READY_TRIES:-300}"); do
        if grep -q '"cmd":"proxy socks","ok":true' "$TMPDIR_RUN/hub.out" 2>/dev/null; then
            ready=1
            break
        fi
        sleep 0.1
    done
    if [ "$ready" = 0 ]; then
        echo "run $run/$RUNS: FAILED - SOCKS listener never became ready (see $TMPDIR_RUN)"
        failures=$((failures + 1))
        for pid in "${PIDS[@]:-}"; do
            kill "$pid" 2>/dev/null
        done
        PIDS=()
        wait 2>/dev/null
        sleep 0.5
        continue
    fi

    if ! python3 "$HERE/pump.py" "$SPORT" "$SINKPORT" "$MIB" 2>&1 |
        sed "s/^pumped /run $run\/$RUNS: /" | tee -a "$TMPDIR_RUN/results.txt"; then
        echo "run $run/$RUNS: FAILED - pump error" >&2
        failures=$((failures + 1))
    fi

    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null
    done
    PIDS=()
    wait 2>/dev/null
    sleep 0.3
done

if [ -s "$TMPDIR_RUN/results.txt" ]; then
    awk '
        /->/ {
            for (i = 2; i <= NF; i++)
                if ($i == "MiB/s") { v[++n] = $(i - 1) + 0 }
        }
        END {
            if (n == 0) { exit 0 }
            sum = 0; min = v[1]; max = v[1]
            for (i = 1; i <= n; i++) {
                sum += v[i]
                if (v[i] < min) min = v[i]
                if (v[i] > max) max = v[i]
            }
            mean = sum / n
            printf "summary: %d runs, mean %.1f MiB/s, min %.1f, max %.1f\n", n, mean, min, max
        }
    ' "$TMPDIR_RUN/results.txt"
else
    echo "summary: no successful runs"
fi

if [ "$failures" -gt 0 ]; then
    echo "FAILED: $failures of $RUNS run(s) failed; benchmark result is not trustworthy" >&2
    exit 1
fi
