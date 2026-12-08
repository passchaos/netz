#!/usr/bin/env bash
set -euo pipefail

# Balanced 2x2 matrix for the WebTransport wtransport benchmark.
#
# Runs netz/netz, both cross pairs and wtransport/wtransport through the
# harness `--only` selector in rotated order. Every invocation uses the same
# workload and the harness checker must accept it.
#
# Usage:
#   webtransport_wtransport_bench_matrix.sh <netz-client> <netz-server> \
#     <out-dir> [repeats] [mode] [pmtud]

netz_client=${1:?netz WebTransport client executable path}
netz_server=${2:?netz WebTransport server executable path}
out_dir=${3:?output directory for per-run logs}
repeats=${4:-2}
mode=${5:-stream}
pmtud=${6:-false}

if ! [[ $repeats =~ ^[1-9][0-9]*$ ]]; then
  echo "repeats must be a positive integer" >&2
  exit 2
fi

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
harness="$script_dir/webtransport_wtransport.sh"
pairs=(
  netz-client+netz-server
  netz-client+wtransport-server
  wtransport-client+netz-server
  wtransport-client+wtransport-server
)
mkdir -p "$out_dir"

case $mode in
  stream)
    workload_args=(--mode=stream --warmup=20 --iterations=5 --streams=1 \
      --bytes-per-stream=4194304 --chunk-bytes=16384 --stream-window=1048576 \
      --timeout-ms=30000)
    ;;
  datagram-pingpong)
    workload_args=(--mode=datagram-pingpong --warmup=200 --iterations=5000 \
      --streams=1 --payload-bytes=32 --stream-window=1048576 --timeout-ms=30000)
    ;;
  *)
    echo "mode must be stream or datagram-pingpong" >&2
    exit 2
    ;;
esac

printf 'record=matrix_config protocol=webtransport repeats=%d mode=%s pairs=%s\n' \
  "$repeats" "$mode" "$(IFS=,; echo "${pairs[*]}")"

for repeat in $(seq 1 "$repeats"); do
  for rotation in 0 1 2 3; do
    for offset in 0 1 2 3; do
      pair=${pairs[$(((offset + rotation) % 4))]}
      log="$out_dir/r$repeat-rot$rotation-$pair.log"
      extra_args=()
      if [[ $pmtud == true ]]; then extra_args+=(--pmtud); fi
      bash "$harness" "$netz_server" "$netz_client" --bench \
        --only="$pair" "${workload_args[@]}" \
        ${extra_args[@]+"${extra_args[@]}"} >"$log" 2>&1
      if [[ $mode == stream ]]; then
        grep 'record=result' "$log" | sed -n \
          "s/.*role_pair=\([^ ]*\).*logical_MiB_s=\([0-9.]*\).*/record=matrix repeat=$repeat rotation=$rotation pairing=\1 logical_MiB_s=\2/p"
      else
        grep 'record=result' "$log" | sed -n \
          "s/.*role_pair=\([^ ]*\).*p50_ns=\([0-9]*\).*/record=matrix repeat=$repeat rotation=$rotation pairing=\1 p50_ns=\2/p"
      fi
    done
  done
done
