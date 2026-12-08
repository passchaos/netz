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
#     <out-dir> [repeats]

netz_client=${1:?netz WebTransport client executable path}
netz_server=${2:?netz WebTransport server executable path}
out_dir=${3:?output directory for per-run logs}
repeats=${4:-2}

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

printf 'record=matrix_config protocol=webtransport repeats=%d mode=stream bytes_per_stream=4194304 pairs=%s\n' \
  "$repeats" "$(IFS=,; echo "${pairs[*]}")"

for repeat in $(seq 1 "$repeats"); do
  for rotation in 0 1 2 3; do
    for offset in 0 1 2 3; do
      pair=${pairs[$(((offset + rotation) % 4))]}
      log="$out_dir/r$repeat-rot$rotation-$pair.log"
      bash "$harness" "$netz_server" "$netz_client" --bench \
        --mode=stream --only="$pair" --warmup=20 --iterations=5 \
        --streams=1 --bytes-per-stream=4194304 --chunk-bytes=16384 \
        --stream-window=1048576 --timeout-ms=30000 >"$log" 2>&1
      grep 'record=result' "$log" | sed -n \
        "s/.*role_pair=\([^ ]*\).*logical_MiB_s=\([0-9.]*\).*/record=matrix repeat=$repeat rotation=$rotation pairing=\1 logical_MiB_s=\2/p"
    done
  done
done
