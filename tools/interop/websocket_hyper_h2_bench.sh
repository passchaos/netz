#!/usr/bin/env bash
set -euo pipefail

# macOS does not ship GNU timeout. The Python fallback waits on the child
# directly so no watchdog process outlives the gate.
run_with_timeout() {
  local seconds=$1
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${seconds}s" "$@"
    return
  fi
  if command -v gtimeout >/dev/null 2>&1; then
    gtimeout "${seconds}s" "$@"
    return
  fi
  python3 - "$seconds" "$@" <<'PY'
import subprocess
import sys

try:
    completed = subprocess.run(sys.argv[2:], timeout=float(sys.argv[1]))
except subprocess.TimeoutExpired:
    sys.exit(124)
sys.exit(completed.returncode)
PY
}

# taskset is Linux-only. The comparison still runs unpinned elsewhere.
run_pinned_with_timeout() {
  local seconds=$1
  local cpu=$2
  shift 2
  if command -v taskset >/dev/null 2>&1; then
    run_with_timeout "$seconds" taskset -c "$cpu" "$@"
  else
    run_with_timeout "$seconds" "$@"
  fi
}

netz_client=${1:?netz RFC 8441 benchmark client path}
netz_server=${2:?netz RFC 8441 benchmark server path}
shift 2
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
manifest="$repo_root/tools/hyper_http2_flow/Cargo.toml"
peer="$repo_root/tools/hyper_http2_flow/target/release/netz-hyper-http2-websocket-bench"
work=$(mktemp -d)
server_pid=
# Keep the diagnostic channel on a saved descriptor: when a redirection-scoped
# command fails under set -e, bash 3.2 runs the EXIT trap with that redirection
# still active, and dumping through stderr would append a log to itself.
exec 3>&2
cleanup() {
  if [[ -n $server_pid ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
on_exit() {
  local status=$?
  if [[ $status -ne 0 ]]; then
    while IFS= read -r log_file; do
      echo "===== $log_file =====" >&3
      cat "$log_file" >&3
    done < <(find "$work" -type f \
      \( -name '*.log' -o -name '*.rss' \) -size +0c | sort)
  fi
  cleanup
  exit "$status"
}
trap on_exit EXIT

stats=false
controls=false
only=
warmup=20
iterations=1000
payload_bytes=4096
timeout_ms=30000
forward_args=()
for arg in "$@"; do
  case "$arg" in
    --stats)
      stats=true
      forward_args+=("$arg")
      ;;
    --controls) controls=true ;;
    --only=*) only=${arg#--only=} ;;
    --warmup=*)
      warmup=${arg#--warmup=}
      forward_args+=("$arg")
      ;;
    --iterations=*)
      iterations=${arg#--iterations=}
      forward_args+=("$arg")
      ;;
    --payload-bytes=*)
      payload_bytes=${arg#--payload-bytes=}
      forward_args+=("$arg")
      ;;
    --timeout-ms=*)
      timeout_ms=${arg#--timeout-ms=}
      forward_args+=("$arg")
      ;;
    *) forward_args+=("$arg") ;;
  esac
done
time_command=()
rss_source=gnu-time-maxrss
if [[ -n ${TIME_BIN:-} ]]; then
  if [[ ! -x $TIME_BIN ]]; then
    echo "time executable not found at $TIME_BIN" >&2
    exit 127
  fi
  time_command=("$TIME_BIN")
elif [[ -x /usr/bin/time ]]; then
  time_command=(/usr/bin/time)
elif command -v busybox >/dev/null 2>&1; then
  time_command=("$(command -v busybox)" time)
  rss_source=busybox-time-maxrss
fi
if [[ $stats == true && ${#time_command[@]} -eq 0 ]]; then
  echo 'GNU or BusyBox time not found' >&2
  exit 127
fi
cargo_args=(build --quiet --release --offline --locked \
  --manifest-path "$manifest" \
  --bin netz-hyper-http2-websocket-bench)
if [[ $stats == true ]]; then
  cargo_args+=(--features allocation-stats)
fi
cargo "${cargo_args[@]}"

free_tcp_port() {
  python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}
wait_for_line() {
  local pid=$1 log=$2 prefix=$3
  for _ in $(seq 1 600); do
    if grep -q "^${prefix}=" "$log"; then return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then cat "$log" >&2; return 1; fi
    sleep 0.05
  done
  echo "timed out waiting for $prefix" >&2
  return 1
}
# sched_getaffinity is Linux-only; other hosts fall back to every online CPU
# and the unpinned run_pinned_with_timeout path.
bench_cpus=($(python3 - <<'PY'
import os
try:
    cpus = sorted(os.sched_getaffinity(0))
except AttributeError:
    cpus = list(range(os.cpu_count() or 1))
print(" ".join(str(cpu) for cpu in cpus[:2]))
PY
))
if [[ ${#bench_cpus[@]} -lt 2 ]]; then
  echo 'WebSocket-over-H2 comparison requires two available CPUs' >&2
  exit 1
fi
client_cpu=${bench_cpus[0]}
server_cpu=${bench_cpus[1]}
echo "benchmark_cpu_layout=client:$client_cpu,server:$server_cpu"

check_result() {
  local check_args=(python3 \
    "$repo_root/tools/interop/websocket_h2_benchmark_check.py" \
    --role-pair="$1" --warmup="$warmup" --iterations="$iterations" \
    --payload-bytes="$payload_bytes" --timeout-ms="$timeout_ms" \
    --client-log="$2" --server-log="$3")
  if [[ -n ${4:-} ]]; then
    check_args+=(--client-rss="$4" --server-rss="$5" \
      --rss-source="$rss_source")
  fi
  "${check_args[@]}"
}

# Every endpoint receives the explicit role pair, so the cross pairs and the
# same-implementation controls share one record format and the checker can
# attribute a result to the stack that produced it.
run_pair() {
  local role_pair=$1
  local server_kind=$2
  local client_kind=$3
  local key=${role_pair//+/_}
  local server_log="$work/$key-server.log"
  local client_log="$work/$key-client.log"
  local server_rss="$work/$key-server.rss"
  local client_rss="$work/$key-client.rss"
  local server_cmd client_cmd server_prefix
  case "$server_kind" in
    hyper)
      server_cmd=("$peer" server "$port" "--role-pair=$role_pair")
      server_prefix=HYPER_WEBSOCKET_H2_BENCH_PORT
      ;;
    netz)
      server_cmd=("$netz_server" bench-server "$port" "--role-pair=$role_pair")
      server_prefix=NETZ_WEBSOCKET_H2_BENCH_PORT
      ;;
    *)
      echo "invalid server implementation $server_kind" >&2
      return 1
      ;;
  esac
  case "$client_kind" in
    hyper) client_cmd=("$peer" client "$port" "--role-pair=$role_pair") ;;
    netz) client_cmd=("$netz_client" bench-client "$port" "--role-pair=$role_pair") ;;
    *)
      echo "invalid client implementation $client_kind" >&2
      return 1
      ;;
  esac
  if [[ $stats == true ]]; then
    run_pinned_with_timeout 180 "$server_cpu" \
      "${time_command[@]}" -f '%M' -o "$server_rss" \
      "${server_cmd[@]}" ${forward_args[@]+"${forward_args[@]}"} \
      >"$server_log" 2>&1 &
  else
    run_pinned_with_timeout 180 "$server_cpu" \
      "${server_cmd[@]}" ${forward_args[@]+"${forward_args[@]}"} \
      >"$server_log" 2>&1 &
  fi
  server_pid=$!
  wait_for_line "$server_pid" "$server_log" "$server_prefix"
  if [[ $stats == true ]]; then
    run_pinned_with_timeout 180 "$client_cpu" \
      "${time_command[@]}" -f '%M' -o "$client_rss" \
      "${client_cmd[@]}" ${forward_args[@]+"${forward_args[@]}"} \
      >"$client_log" 2>&1
  else
    run_pinned_with_timeout 180 "$client_cpu" \
      "${client_cmd[@]}" ${forward_args[@]+"${forward_args[@]}"} \
      >"$client_log" 2>&1
  fi
  wait "$server_pid"
  server_pid=
  if [[ $stats == true ]]; then
    check_result "$role_pair" "$client_log" "$server_log" \
      "$client_rss" "$server_rss"
  else
    check_result "$role_pair" "$client_log" "$server_log"
  fi
  cat "$server_log"
  cat "$client_log"
}

run_named_pair() {
  case "$1" in
    netz-client+hyper-server) run_pair "$1" hyper netz ;;
    hyper-client+netz-server) run_pair "$1" netz hyper ;;
    netz-client+netz-server) run_pair "$1" netz netz ;;
    hyper-client+hyper-server) run_pair "$1" hyper hyper ;;
    *)
      echo "invalid role pair $1" >&2
      return 1
      ;;
  esac
}

# --only isolates one pair so a driver can interleave and balance pair order
# across batches; otherwise the cross pairs run first and --controls adds the
# same-implementation controls.
if [[ -n $only ]]; then
  port=$(free_tcp_port)
  run_named_pair "$only"
else
  port=$(free_tcp_port)
  run_named_pair netz-client+hyper-server
  port=$(free_tcp_port)
  run_named_pair hyper-client+netz-server
  if [[ $controls == true ]]; then
    port=$(free_tcp_port)
    run_named_pair netz-client+netz-server
    port=$(free_tcp_port)
    run_named_pair hyper-client+hyper-server
  fi
fi
