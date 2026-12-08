#!/usr/bin/env bash
set -euo pipefail

# Attribute the HTTP/1 pipeline gap to the client or server side.
#
# Every configuration runs the same 16-deep pipeline with the same warmup and
# iteration counts. `NN-both` and `HH-both` reproduce the gate's single-process
# shapes; the split pairings start the server and client as separate processes
# so each side can be sampled and swapped independently:
#
#   NN-split  netz client   + netz server
#   NH        netz client   + Hyper server
#   HN        Hyper client  + netz server
#   HH-split  Hyper client  + Hyper server
#
# The measured value is always the client-side ns/request, so a fast client
# against a slow server still reports the full round-trip cost.

netz_pipeline=${1:?netz pipeline executable path}
hyper_pipeline=${2:?hyper pipeline executable path}
rounds=${3:-5}
warmup=${4:-200}
iterations=${5:-2000}

if ! [[ $rounds =~ ^[0-9]+$ ]] || (( rounds == 0 )); then
  echo "rounds must be a positive integer" >&2
  exit 2
fi

work=$(mktemp -d)
server_pid=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

wait_port() {
  local log=$1
  local port=
  for _ in $(seq 1 400); do
    port=$(sed -n \
      's/.*record=server_listening .* port=\([0-9][0-9]*\).*/\1/p' \
      "$log" | head -1)
    if [[ -n $port ]]; then
      printf '%s\n' "$port"
      return 0
    fi
    sleep 0.05
  done
  echo "server did not announce a port: $log" >&2
  head -c 4096 "$log" >&2
  return 1
}

extract_ns() {
  local log=$1
  sed -n \
    's/.*record=result .* ns_per_request=\([0-9][0-9]*\).*/\1/p' \
    "$log" | head -1
}

run_both() {
  local binary=$1 pairing=$2 round=$3
  local log="$work/$pairing-$round.log"
  "$binary" --role=both --warmup="$warmup" \
    --iterations="$iterations" >"$log" 2>&1
  local ns
  ns=$(extract_ns "$log")
  if [[ -z $ns ]]; then
    head -c 4096 "$log" >&2
    return 1
  fi
  printf 'record=crosspair round=%d pairing=%s topology=both ns_per_request=%s\n' \
    "$round" "$pairing" "$ns"
}

run_split() {
  local client=$1 server=$2 pairing=$3 round=$4
  local server_log="$work/$pairing-server-$round.log"
  local client_log="$work/$pairing-client-$round.log"
  "$server" --role=server --warmup="$warmup" \
    --iterations="$iterations" >"$server_log" 2>&1 &
  server_pid=$!
  local port
  port=$(wait_port "$server_log")
  "$client" --role=client --port="$port" --warmup="$warmup" \
    --iterations="$iterations" >"$client_log" 2>&1
  wait "$server_pid"
  server_pid=
  local ns
  ns=$(extract_ns "$client_log")
  if [[ -z $ns ]]; then
    head -c 4096 "$client_log" >&2
    return 1
  fi
  printf 'record=crosspair round=%d pairing=%s topology=split ns_per_request=%s\n' \
    "$round" "$pairing" "$ns"
}

printf 'record=crosspair_config rounds=%d warmup=%d iterations=%d netz_binary_sha256=%s hyper_binary_sha256=%s\n' \
  "$rounds" "$warmup" "$iterations" \
  "$(sha256 "$netz_pipeline")" "$(sha256 "$hyper_pipeline")"

for round in $(seq 1 "$rounds"); do
  case $(((round - 1) % 6)) in
    0) order="NN-both NN-split NH HN HH-split HH-both" ;;
    1) order="NN-split NH HN HH-split HH-both NN-both" ;;
    2) order="NH HN HH-split HH-both NN-both NN-split" ;;
    3) order="HN HH-split HH-both NN-both NN-split NH" ;;
    4) order="HH-split HH-both NN-both NN-split NH HN" ;;
    5) order="HH-both NN-both NN-split NH HN HH-split" ;;
  esac
  for pairing in $order; do
    case $pairing in
      NN-both) run_both "$netz_pipeline" NN-both "$round" ;;
      HH-both) run_both "$hyper_pipeline" HH-both "$round" ;;
      NN-split) run_split "$netz_pipeline" "$netz_pipeline" NN-split "$round" ;;
      NH) run_split "$netz_pipeline" "$hyper_pipeline" NH "$round" ;;
      HN) run_split "$hyper_pipeline" "$netz_pipeline" HN "$round" ;;
      HH-split) run_split "$hyper_pipeline" "$hyper_pipeline" HH-split "$round" ;;
    esac
  done
done
