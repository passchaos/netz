#!/usr/bin/env bash
set -euo pipefail

# Balanced 2x2 matrix for the WebSocket-over-H3 quic-go benchmark.
#
# Runs netz/netz, both cross pairs and quic-go/quic-go through the harness
# `--only` selector in rotated order. Every invocation uses the same workload
# and the harness checker must accept it.
#
# Usage:
#   websocket_h3_quic_go_bench_matrix.sh <netz-client> <netz-server> <out-dir> \
#     [repeats] [warmup] [iterations] [payload-bytes]
#
# Go must be on PATH and `python3` must be 3.10+ for the harness.

client=${1:?netz WebSocket H3 client executable path}
server=${2:?netz WebSocket H3 server executable path}
out_dir=${3:?output directory for per-run logs}
repeats=${4:-2}
warmup=${5:-20}
iterations=${6:-1000}
payload_bytes=${7:-4096}

if ! [[ $repeats =~ ^[1-9][0-9]*$ ]]; then
  echo "repeats must be a positive integer" >&2
  exit 2
fi

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
harness="$script_dir/websocket_h3_quic_go.sh"
pairs=(
  netz-client+netz-server
  netz-client+quic-go-server
  quic-go-client+netz-server
  quic-go-client+quic-go-server
)
mkdir -p "$out_dir"

printf 'record=matrix_config protocol=websocket-h3 repeats=%d warmup=%d iterations=%d payload_bytes=%d pairs=%s\n' \
  "$repeats" "$warmup" "$iterations" "$payload_bytes" \
  "$(IFS=,; echo "${pairs[*]}")"

for repeat in $(seq 1 "$repeats"); do
  for rotation in 0 1 2 3; do
    for offset in 0 1 2 3; do
      pair=${pairs[$(((offset + rotation) % 4))]}
      log="$out_dir/r$repeat-rot$rotation-$pair.log"
      bash "$harness" "$client" "$server" --bench --only="$pair" \
        --warmup="$warmup" --iterations="$iterations" \
        --payload-bytes="$payload_bytes" >"$log" 2>&1
      grep 'record=result' "$log" | sed -n \
        "s/.*role_pair=\([^ ]*\).*logical_MiB_s=\([0-9.]*\).*/record=matrix repeat=$repeat rotation=$rotation pairing=\1 logical_MiB_s=\2/p"
    done
  done
done
