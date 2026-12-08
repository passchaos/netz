#!/usr/bin/env bash
set -euo pipefail

# Balanced 2x2 matrix for the HTTP/3 quic-go benchmark.
#
# Runs the four role pairs (netz/netz, netz/quic-go, quic-go/netz,
# quic-go/quic-go) through the harness `--only` selector in rotated order, so
# position and drift do not favour one implementation. Every invocation uses
# the same workload and the harness checker must accept it.
#
# Usage:
#   http3_quic_go_bench_matrix.sh <netz-client> <netz-server> <mode> <out-dir> \
#     [repeats] [warmup] [iterations] [streams] [body-bytes] [stream-window] \
#     [pmtud]
#
# Go must be on PATH (the harness builds and tests the quic-go fixture), and
# Python 3.10+ must be the `python3` the harness sees.

client=${1:?netz HTTP/3 client executable path}
server=${2:?netz HTTP/3 server executable path}
mode=${3:?upload or download}
out_dir=${4:?output directory for per-run logs}
repeats=${5:-2}
warmup=${6:-1}
iterations=${7:-3}
streams=${8:-4}
body_bytes=${9:-4194304}
stream_window=${10:-1048576}
pmtud=${11:-false}

case $mode in
  upload | download) ;;
  *)
    echo "mode must be upload or download" >&2
    exit 2
    ;;
esac
if ! [[ $repeats =~ ^[1-9][0-9]*$ ]]; then
  echo "repeats must be a positive integer" >&2
  exit 2
fi

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
harness="$script_dir/http3_quic_go.sh"
pairs=(
  netz-client+netz-server
  netz-client+quic-go-server
  quic-go-client+netz-server
  quic-go-client+quic-go-server
)
mkdir -p "$out_dir"

printf 'record=matrix_config mode=%s repeats=%d warmup=%d iterations=%d streams=%d body_bytes=%d stream_window=%d pairs=%s\n' \
  "$mode" "$repeats" "$warmup" "$iterations" "$streams" "$body_bytes" \
  "$stream_window" "$(IFS=,; echo "${pairs[*]}")"

for repeat in $(seq 1 "$repeats"); do
  for rotation in 0 1 2 3; do
    for offset in 0 1 2 3; do
      pair=${pairs[$(((offset + rotation) % 4))]}
      log="$out_dir/$mode-r$repeat-rot$rotation-$pair.log"
      extra_args=()
      if [[ $pmtud == true ]]; then extra_args+=(--pmtud); fi
      bash "$harness" "$client" "$server" --bench --only="$pair" \
        --mode="$mode" --warmup="$warmup" --iterations="$iterations" \
        --streams="$streams" --body-bytes="$body_bytes" \
        --stream-window="$stream_window" \
        ${extra_args[@]+"${extra_args[@]}"} >"$log" 2>&1
      grep 'record=result' "$log" | sed -n \
        "s/.*role_pair=\([^ ]*\).*logical_MiB_s=\([0-9.]*\).*/record=matrix mode=$mode repeat=$repeat rotation=$rotation pairing=\1 logical_MiB_s=\2/p"
    done
  done
done
