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

# Benchmark redirections point a client's stdout/stderr at its own log. If the
# EXIT trap fires while such a redirection is still active, echoing that log
# through fd 2 would read and write the same file, growing it without bound.
# Keep the original stderr on fd 3 and cap every dump.
exec 3>&2

dump_log() {
  local path=$1
  local limit=${2:-65536}
  [[ -f $path ]] || return 0
  head -c "$limit" "$path"
  if (( $(wc -c <"$path") > limit )); then
    printf '\n[log truncated after %d bytes: %s]\n' "$limit" "$path"
  fi
}

netz_server=${1:?netz server executable path}
netz_client=${2:?netz client executable path}
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
client_manifest="$repo_root/tools/interop/webtransport_wtransport/Cargo.toml"
work=$(mktemp -d)
server_pid=
rust_log=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
on_exit() {
  local status=$?
  if [[ $status -ne 0 ]]; then
    while IFS= read -r log; do
      echo "===== $log =====" >&3
      dump_log "$log" >&3
    done < <(find "$work" -type f \
      \( -name '*.log' -o -name '*.rss' \) -size +0c | sort)
  fi
  cleanup
  exit "$status"
}
trap on_exit EXIT

if [[ ${3:-} == --bench ]]; then
  shift 3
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
    echo 'WebTransport comparison requires two available CPUs' >&2
    exit 1
  fi
  client_cpu=${bench_cpus[0]}
  server_cpu=${bench_cpus[1]}
  requested_modes=(stream datagram-pingpong)
  common_args=()
  stats=false
  traffic=false
  warmup_override=
  iterations_override=
  streams=1
  bytes_per_stream=4194304
  payload_bytes=32
  chunk_bytes=16384
  stream_window=1048576
  timeout_ms=30000
  netz_ack_every=2
  netz_max_ack_delay_us=25000
  pmtud=false
  pmtud_max_probe_size=1472
  only_pair=
  for arg in "$@"; do
    if [[ $arg == --mode=* ]]; then
      requested_modes=("${arg#--mode=}")
    elif [[ $arg == --only=* ]]; then
      if [[ -n $only_pair ]]; then
        echo 'duplicate --only option' >&2
        exit 2
      fi
      only_pair=${arg#--only=}
    else
      common_args+=("$arg")
      case "$arg" in
        --stats) stats=true ;;
        --traffic) traffic=true ;;
        --pmtud) pmtud=true ;;
        --pmtud-max-probe-size=*)
          pmtud_max_probe_size=${arg#--pmtud-max-probe-size=}
          ;;
        --warmup=*) warmup_override=${arg#--warmup=} ;;
        --iterations=*) iterations_override=${arg#--iterations=} ;;
        --streams=*) streams=${arg#--streams=} ;;
        --bytes-per-stream=*) bytes_per_stream=${arg#--bytes-per-stream=} ;;
        --payload-bytes=*) payload_bytes=${arg#--payload-bytes=} ;;
        --chunk-bytes=*) chunk_bytes=${arg#--chunk-bytes=} ;;
        --stream-window=*) stream_window=${arg#--stream-window=} ;;
        --timeout-ms=*) timeout_ms=${arg#--timeout-ms=} ;;
        --netz-ack-every=*) netz_ack_every=${arg#--netz-ack-every=} ;;
        --netz-max-ack-delay-us=*)
          netz_max_ack_delay_us=${arg#--netz-max-ack-delay-us=}
          ;;
      esac
    fi
  done
  if [[ $stats == true && $traffic == true ]]; then
    echo '--stats and --traffic must run separately' >&2
    exit 2
  fi
  case $only_pair in
    "" | netz-client+netz-server | netz-client+wtransport-server | \
      wtransport-client+netz-server | wtransport-client+wtransport-server) ;;
    *)
      echo "unsupported --only role pair: $only_pair" >&2
      exit 2
      ;;
  esac
  run_nn=false
  run_nc_ws=false
  run_wc_ns=false
  run_ww=false
  if [[ -z $only_pair ]]; then
    run_nc_ws=true
    run_wc_ns=true
  else
    case $only_pair in
      netz-client+netz-server) run_nn=true ;;
      netz-client+wtransport-server) run_nc_ws=true ;;
      wtransport-client+netz-server) run_wc_ns=true ;;
      wtransport-client+wtransport-server) run_ww=true ;;
    esac
  fi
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
  cargo_args=(build --quiet --release --locked --manifest-path "$client_manifest")
  if [[ $stats == true ]]; then
    cargo_args+=(--features allocation-stats)
  fi
  cargo "${cargo_args[@]}"
  rust_bench="$repo_root/tools/interop/webtransport_wtransport/target/release/netz-webtransport-wtransport"

  wait_for_port() {
    local pid=$1
    local log=$2
    local prefix=$3
    local value=
    for _ in $(seq 1 600); do
      value=$(sed -n "s/^${prefix}=//p" "$log" | head -1)
      if [[ -n $value ]]; then
        printf '%s\n' "$value"
        return 0
      fi
      if ! kill -0 "$pid" 2>/dev/null; then
        dump_log "$log" >&3
        return 1
      fi
      sleep 0.05
    done
    echo "timed out waiting for ${prefix}" >&3
    dump_log "$log" >&3
    return 1
  }

  run_benchmark_pair() {
    local benchmark_mode=$1
    local pair_dir="$work/$benchmark_mode"
    mkdir -p "$pair_dir"
    local mode_args=("--mode=$benchmark_mode" ${common_args[@]+"${common_args[@]}"})
    local result_mode=$benchmark_mode
    local warmup=${warmup_override:-20}
    local iterations=${iterations_override:-5}
    if [[ $benchmark_mode == datagram-pingpong ]]; then
      warmup=${warmup_override:-200}
      iterations=${iterations_override:-5000}
    else
      result_mode=stream-upload
    fi

    check_result() {
      local check_args=(python3 \
        "$repo_root/tools/interop/webtransport_benchmark_check.py" \
        --role-pair="$1" --mode="$result_mode" --warmup="$warmup" \
        --iterations="$iterations" --streams="$streams" \
        --bytes-per-stream="$bytes_per_stream" \
        --payload-bytes="$payload_bytes" --chunk-bytes="$chunk_bytes" \
        --stream-window="$stream_window" --timeout-ms="$timeout_ms" \
        --netz-ack-every="$netz_ack_every" \
        --netz-max-ack-delay-us="$netz_max_ack_delay_us" \
        --client-log="$2" --server-log="$3")
      if [[ $pmtud == true ]]; then
        check_args+=(--pmtud --pmtud-max-probe-size="$pmtud_max_probe_size")
      fi
      if [[ -n ${4:-} ]]; then
        check_args+=(--client-rss="$4" --server-rss="$5" \
          --rss-source="$rss_source")
      fi
      if [[ $traffic == true ]]; then
        check_args+=(--require-traffic)
      fi
      "${check_args[@]}"
    }

    if [[ $run_wc_ns == true ]]; then
      if [[ $stats == true ]]; then
        run_pinned_with_timeout 180 "$server_cpu" \
          "${time_command[@]}" -f '%M' -o "$pair_dir/netz-server.rss" \
          "$netz_server" bench-server 0 "${mode_args[@]}" \
          >"$pair_dir/netz-server.log" 2>&1 &
      else
        run_pinned_with_timeout 180 "$server_cpu" \
          "$netz_server" bench-server 0 "${mode_args[@]}" \
          >"$pair_dir/netz-server.log" 2>&1 &
      fi
      server_pid=$!
      local netz_port
      netz_port=$(wait_for_port "$server_pid" \
        "$pair_dir/netz-server.log" NETZ_BENCH_PORT)
      if [[ $stats == true ]]; then
        run_pinned_with_timeout 180 "$client_cpu" \
          "${time_command[@]}" -f '%M' -o "$pair_dir/wtransport-client.rss" \
          "$rust_bench" bench-client "$netz_port" "${mode_args[@]}" \
          >"$pair_dir/wtransport-client.log" 2>&1
      else
        run_pinned_with_timeout 180 "$client_cpu" \
          "$rust_bench" bench-client "$netz_port" "${mode_args[@]}" \
          >"$pair_dir/wtransport-client.log" 2>&1
      fi
      wait "$server_pid"
      server_pid=
      if [[ $stats == true ]]; then
        check_result wtransport-client+netz-server \
          "$pair_dir/wtransport-client.log" "$pair_dir/netz-server.log" \
          "$pair_dir/wtransport-client.rss" "$pair_dir/netz-server.rss"
      else
        check_result wtransport-client+netz-server \
          "$pair_dir/wtransport-client.log" "$pair_dir/netz-server.log"
      fi
      dump_log "$pair_dir/netz-server.log"
      dump_log "$pair_dir/wtransport-client.log"
    fi

    if [[ $run_nc_ws == true ]]; then
      rust_log="$pair_dir/wtransport-server.log"
      if [[ $stats == true ]]; then
        run_pinned_with_timeout 180 "$server_cpu" \
          "${time_command[@]}" -f '%M' -o "$pair_dir/wtransport-server.rss" \
          "$rust_bench" bench-server 0 "${mode_args[@]}" >"$rust_log" 2>&1 &
      else
        run_pinned_with_timeout 180 "$server_cpu" \
          "$rust_bench" bench-server 0 "${mode_args[@]}" >"$rust_log" 2>&1 &
      fi
      server_pid=$!
      local rust_port
      rust_port=$(wait_for_port "$server_pid" "$rust_log" \
        WTRANSPORT_BENCH_PORT)
      if [[ $stats == true ]]; then
        run_pinned_with_timeout 180 "$client_cpu" \
          "${time_command[@]}" -f '%M' -o "$pair_dir/netz-client.rss" \
          "$netz_client" bench-client "$rust_port" "${mode_args[@]}" \
          >"$pair_dir/netz-client.log" 2>&1
      else
        run_pinned_with_timeout 180 "$client_cpu" \
          "$netz_client" bench-client "$rust_port" "${mode_args[@]}" \
          >"$pair_dir/netz-client.log" 2>&1
      fi
      wait "$server_pid"
      server_pid=
      if [[ $stats == true ]]; then
        check_result netz-client+wtransport-server \
          "$pair_dir/netz-client.log" "$pair_dir/wtransport-server.log" \
          "$pair_dir/netz-client.rss" "$pair_dir/wtransport-server.rss"
      else
        check_result netz-client+wtransport-server \
          "$pair_dir/netz-client.log" "$pair_dir/wtransport-server.log"
      fi
      dump_log "$rust_log"
      dump_log "$pair_dir/netz-client.log"
    fi
    if [[ $run_nn == true ]]; then
      if [[ $stats == true ]]; then
        run_pinned_with_timeout 180 "$server_cpu" \
          "${time_command[@]}" -f '%M' -o "$pair_dir/netz-server.rss" \
          "$netz_server" bench-server 0 \
          --role-pair=netz-client+netz-server "${mode_args[@]}" \
          >"$pair_dir/netz-server.log" 2>&1 &
      else
        run_pinned_with_timeout 180 "$server_cpu" "$netz_server" \
          bench-server 0 --role-pair=netz-client+netz-server \
          "${mode_args[@]}" >"$pair_dir/netz-server.log" 2>&1 &
      fi
      server_pid=$!
      local netz_port
      netz_port=$(wait_for_port "$server_pid" \
        "$pair_dir/netz-server.log" NETZ_BENCH_PORT)
      if [[ $stats == true ]]; then
        run_pinned_with_timeout 180 "$client_cpu" \
          "${time_command[@]}" -f '%M' -o "$pair_dir/netz-client.rss" \
          "$netz_client" bench-client "$netz_port" \
          --role-pair=netz-client+netz-server "${mode_args[@]}" \
          >"$pair_dir/netz-client.log" 2>&1
      else
        run_pinned_with_timeout 180 "$client_cpu" "$netz_client" \
          bench-client "$netz_port" \
          --role-pair=netz-client+netz-server "${mode_args[@]}" \
          >"$pair_dir/netz-client.log" 2>&1
      fi
      wait "$server_pid"
      server_pid=
      if [[ $stats == true ]]; then
        check_result netz-client+netz-server \
          "$pair_dir/netz-client.log" "$pair_dir/netz-server.log" \
          "$pair_dir/netz-client.rss" "$pair_dir/netz-server.rss"
      else
        check_result netz-client+netz-server \
          "$pair_dir/netz-client.log" "$pair_dir/netz-server.log"
      fi
      dump_log "$pair_dir/netz-server.log"
      dump_log "$pair_dir/netz-client.log"
    fi
    if [[ $run_ww == true ]]; then
      "$rust_bench" bench-server 0 \
        --role-pair=wtransport-client+wtransport-server \
        "${mode_args[@]}" >"$pair_dir/wtransport-server.log" 2>&1 &
      server_pid=$!
      local rust_port
      rust_port=$(wait_for_port "$server_pid" \
        "$pair_dir/wtransport-server.log" WTRANSPORT_BENCH_PORT)
      "$rust_bench" bench-client "$rust_port" \
        --role-pair=wtransport-client+wtransport-server \
        "${mode_args[@]}" >"$pair_dir/wtransport-client.log" 2>&1
      wait "$server_pid"
      server_pid=
      check_result wtransport-client+wtransport-server \
        "$pair_dir/wtransport-client.log" "$pair_dir/wtransport-server.log"
      dump_log "$pair_dir/wtransport-server.log"
      dump_log "$pair_dir/wtransport-client.log"
    fi
  }

  echo "benchmark_cpu_layout=client:$client_cpu,server:$server_cpu"
  for benchmark_mode in "${requested_modes[@]}"; do
    if [[ $benchmark_mode != stream && \
          $benchmark_mode != datagram-pingpong ]]; then
      echo "unsupported benchmark mode: $benchmark_mode" >&2
      exit 1
    fi
    run_benchmark_pair "$benchmark_mode"
  done
  exit 0
fi

port=$(python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)

"$netz_server" "$port" >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'WebTransport interop server listening' "$work/server.log"; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    dump_log "$work/server.log" >&3
    exit 1
  fi
  sleep 0.05
done
if ! grep -q 'WebTransport interop server listening' "$work/server.log"; then
  echo 'timed out waiting for netz WebTransport server' >&2
  dump_log "$work/server.log" >&3
  exit 1
fi

if ! run_with_timeout 180 cargo run --quiet --release --locked \
    --manifest-path "$client_manifest" -- client "$port" \
    >"$work/wtransport-client.log" 2>&1; then
  dump_log "$work/wtransport-client.log" >&3
  dump_log "$work/server.log" >&3
  exit 1
fi
wait "$server_pid"
server_pid=
dump_log "$work/wtransport-client.log"
dump_log "$work/server.log"
grep -Fq \
  'wtransport client interop passed: CONNECT admission-headers=true DATAGRAM max_datagram_size=' \
  "$work/wtransport-client.log"
grep -Fq 'oversized_rejected=true bidi uni reset=71 stop=72 concurrent_sibling=true reuse=true drain-before-close=true close' \
  "$work/wtransport-client.log"
grep -Fq 'client_io=wtransport-quinn-tokio server_io=zio-std-io' \
  "$work/wtransport-client.log"
grep -Fq \
  'netz WebTransport server interop passed: CONNECT DATAGRAM max_datagram_size=' \
  "$work/server.log"
grep -Fq \
  'netz WebTransport interop accepted CONNECT with admission metadata' \
  "$work/server.log"
grep -Fq 'oversized_rejected=true bidi uni reset=71 stop=72 concurrent_sibling=true reuse=true drain-before-connection-close=true close' \
  "$work/server.log"
grep -Fq 'client_io=wtransport-quinn-tokio server_io=zio-std-io' \
  "$work/server.log"

rust_log="$work/wtransport-server.log"
: >"$rust_log"
run_with_timeout 30 cargo run --quiet --release --locked \
  --manifest-path "$client_manifest" -- server \
  >"$rust_log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  rust_port=$(sed -n 's/^WTRANSPORT_PORT=//p' \
    "$rust_log" | head -1)
  if [[ -n "$rust_port" ]]; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    dump_log "$rust_log" >&3
    exit 1
  fi
  sleep 0.05
done
if [[ -z "${rust_port:-}" ]]; then
  echo 'timed out waiting for wtransport server' >&2
  dump_log "$rust_log" >&3
  exit 1
fi
if ! run_with_timeout 30 "$netz_client" "$rust_port" \
    >"$work/netz-client.log" 2>&1; then
  dump_log "$work/netz-client.log" >&3
  dump_log "$rust_log" >&3
  exit 1
fi
wait "$server_pid"
server_pid=
dump_log "$work/netz-client.log"
dump_log "$rust_log"
grep -Fq \
  'netz WebTransport client interop passed: CONNECT uri=true rejection=404 admission-headers=true DATAGRAM max_datagram_size=' \
  "$work/netz-client.log"
grep -Fq 'oversized_rejected=true bidi uni reset=73 stop=74 dropped_stop_sending=1 concurrent_sibling=true reuse=true peer-close' \
  "$work/netz-client.log"
grep -Fq \
  'wtransport server interop passed: CONNECT admission-headers=true DATAGRAM max_datagram_size=' \
  "$rust_log"
grep -Fq 'wtransport server rejected CONNECT with 404' "$rust_log"
grep -Fq 'oversized_rejected=true bidi uni reset=73 stop=74 reuse=true' \
  "$rust_log"
grep -Fq 'client_io=zio-std-io server_io=wtransport-quinn-tokio' \
  "$rust_log"
grep -Fq 'client_io=zio-std-io server_io=wtransport-quinn-tokio' \
  "$work/netz-client.log"
