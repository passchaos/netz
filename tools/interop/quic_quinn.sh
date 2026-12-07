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

netz_client=${1:?netz client executable path}
netz_server=${2:?netz server executable path}
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
quinn_root="$repo_root/../../Work/quinn"
expected_quinn_commit=d9c8c4c695fc64292d9b117844ea6924ca0d0815

if ! command -v cargo >/dev/null 2>&1; then
  echo 'cargo not found; install it to build the Quinn interop fixture' >&2
  exit 127
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo 'openssl not found; install it to create the test identity' >&2
  exit 127
fi

if [[ ${NETZ_QUINN_REGISTRY:-0} == 1 ]]; then
  # Explicit opt-in for hosts without the pinned 0.12 development checkout.
  # The fallback uses the latest published Quinn release and keeps every
  # DATAGRAM, stream, close, and fault mode; the handshake benchmark stays
  # exclusive to the pinned checkout.
  fixture_manifest="$repo_root/tools/interop/quic_quinn/registry/Cargo.toml"
  quinn_peer="$repo_root/tools/interop/quic_quinn/registry/target/release/netz-quic-quinn-interop"
  echo 'using registry Quinn 0.11.11 fallback'
else
  if [[ ! -f "$quinn_root/quinn/Cargo.toml" ]]; then
    echo "Quinn checkout not found under $quinn_root" >&2
    echo 'set NETZ_QUINN_REGISTRY=1 to use the published Quinn fallback' >&2
    exit 127
  fi
  actual_quinn_commit=$(git -C "$quinn_root" rev-parse HEAD)
  if [[ "$actual_quinn_commit" != "$expected_quinn_commit" ]]; then
    echo "Quinn must be checked out at $expected_quinn_commit (found $actual_quinn_commit)" >&2
    exit 1
  fi
  fixture_manifest="$repo_root/tools/interop/quic_quinn/Cargo.toml"
  quinn_peer="$repo_root/tools/interop/quic_quinn/target/release/netz-quic-quinn-interop"
fi

work=$(mktemp -d)
server_pid=
proxy_pid=
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [[ -n "$proxy_pid" ]]; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
on_exit() {
  local status=$?
  if [[ $status -ne 0 ]]; then
    for log in "$work"/*.log; do
      [[ ! -s "$log" ]] || cat "$log" >&2
    done
  fi
  cleanup
  exit "$status"
}
trap on_exit EXIT

free_udp_port() {
  python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

openssl ecparam -name prime256v1 -genkey -noout -out "$work/quinn-ca-key.pem"
openssl req -new -x509 -key "$work/quinn-ca-key.pem" \
  -out "$work/quinn-ca.pem" -days 1 -sha256 -subj '/CN=netz Quinn interop CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl ecparam -name prime256v1 -genkey -noout -out "$work/quinn-key.pem"
openssl req -new -key "$work/quinn-key.pem" -out "$work/quinn.csr" \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost'
cat >"$work/quinn-leaf.ext" <<'EOF'
subjectAltName=DNS:localhost
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
EOF
openssl x509 -req -in "$work/quinn.csr" -CA "$work/quinn-ca.pem" \
  -CAkey "$work/quinn-ca-key.pem" -CAcreateserial \
  -out "$work/quinn-cert.pem" -days 1 -sha256 \
  -extfile "$work/quinn-leaf.ext"

cargo build --quiet --release --locked --manifest-path "$fixture_manifest"

cat >"$work/netz-ca.pem" <<'EOF'
-----BEGIN CERTIFICATE-----
MIIBMDCB1qADAgECAgISNDAKBggqhkjOPQQDAjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwHhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARawLjuCeZXZ7tsfTRAu+FcuRLUr+ELbhoX/6Hs0fLlSZe0NNZYPUqZa65oYGMMs9Ud19Qc/RZMzn4vZv5+EakUoxgwFjAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSQAwRgIhAJFAj+UlV/FOGaVRnB/9l7wXgSet0zn4CdgFIckqC1hEAiEApPR1fJT2M9PVNn3fwdZBboKEoWrUYLVy6sMvbrhNjKU=
-----END CERTIFICATE-----
EOF

run_netz_client_case() {
  local scenario=$1
  local fault=$2
  local expected_netz
  local expected_quinn
  case "$fault" in
    none)
      expected_netz='netz QUIC client interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls'
      expected_quinn='Quinn server interoperated with netz: verified=true version=1 alpn=hq-interop sni=localhost datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls'
      ;;
    loss)
      expected_netz='netz QUIC client interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true fault=loss fault_scope=netz-client-outbound dropped_datagrams=1 unreliable_not_retransmitted=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls'
      expected_quinn='Quinn server interoperated with netz: verified=true version=1 alpn=hq-interop sni=localhost datagram=true fault=loss fault_scope=netz-client-outbound netz_datagrams_received=2 first_datagram_missing=true unreliable_not_retransmitted=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls'
      ;;
    reorder)
      expected_netz='netz QUIC client interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true fault=reorder fault_scope=netz-client-outbound reordered_pairs=1 all_datagrams_received=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls'
      expected_quinn='Quinn server interoperated with netz: verified=true version=1 alpn=hq-interop sni=localhost datagram=true fault=reorder fault_scope=netz-client-outbound netz_datagrams_received=3 reordered=true all_datagrams_received=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls'
      ;;
  esac

  local port
  port=$(free_udp_port)
  local quinn_log="$work/quinn-server-$fault.log"
  local netz_log="$work/netz-client-$fault.log"
  "$quinn_peer" server "$port" "$work/quinn-cert.pem" \
    "$work/quinn-key.pem" "$fault" >"$quinn_log" 2>&1 &
  server_pid=$!
  : >"$netz_log"
  for _ in $(seq 1 200); do
    grep -q 'Quinn interop server listening=' "$quinn_log" && break
    kill -0 "$server_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  grep -q 'Quinn interop server listening=' "$quinn_log" || {
    echo 'timed out waiting for Quinn server' >&2
    exit 1
  }
  run_with_timeout 20 "$netz_client" "$port" "$work/quinn-ca.pem" \
    --peer=quinn --scenario="$scenario" >"$netz_log" 2>&1
  wait "$server_pid"
  server_pid=
  grep -Fq "$expected_netz" "$netz_log"
  grep -Fq "$expected_quinn" "$quinn_log"
  cat "$netz_log"
  cat "$quinn_log"
}

run_quinn_client_case() {
  local mode=$1
  local fault=$2
  local expected_quinn
  local expected_netz
  case "$fault" in
    none)
      expected_quinn='Quinn client interoperated with netz: verified=true version=1 alpn=hq-interop datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io'
      expected_netz='netz QUIC server interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io'
      ;;
    loss)
      expected_quinn='Quinn client interoperated with netz: verified=true version=1 alpn=hq-interop datagram=true fault=loss fault_scope=netz-server-outbound netz_datagrams_received=2 first_datagram_missing=true unreliable_not_retransmitted=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io'
      expected_netz='netz QUIC server interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true fault=loss fault_scope=netz-server-outbound dropped_datagrams=1 unreliable_not_retransmitted=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io'
      ;;
    reorder)
      expected_quinn='Quinn client interoperated with netz: verified=true version=1 alpn=hq-interop datagram=true fault=reorder fault_scope=netz-server-outbound netz_datagrams_received=3 reordered=true all_datagrams_received=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io'
      expected_netz='netz QUIC server interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true fault=reorder fault_scope=netz-server-outbound reordered_pairs=1 all_datagrams_received=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io'
      ;;
  esac

  local port
  port=$(free_udp_port)
  local netz_log="$work/netz-server-$fault.log"
  local quinn_log="$work/quinn-client-$fault.log"
  "$netz_server" "$port" "$mode" >"$netz_log" 2>&1 &
  server_pid=$!
  : >"$quinn_log"
  for _ in $(seq 1 200); do
    grep -q 'netz QUIC interop server listening' "$netz_log" && break
    kill -0 "$server_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  grep -q 'netz QUIC interop server listening' "$netz_log" || {
    echo 'timed out waiting for netz QUIC server' >&2
    exit 1
  }
  run_with_timeout 20 "$quinn_peer" client "$port" "$work/netz-ca.pem" "$fault" \
    >"$quinn_log" 2>&1
  wait "$server_pid"
  server_pid=
  grep -Fq "$expected_quinn" "$quinn_log"
  grep -Fq "$expected_netz" "$netz_log"
  cat "$quinn_log"
  cat "$netz_log"
}

run_netz_client_retry_case() {
  local port
  port=$(free_udp_port)
  local quinn_log="$work/quinn-server-retry.log"
  local netz_log="$work/netz-client-retry.log"
  "$quinn_peer" server "$port" "$work/quinn-cert.pem" \
    "$work/quinn-key.pem" none retry >"$quinn_log" 2>&1 &
  server_pid=$!
  : >"$netz_log"
  for _ in $(seq 1 200); do
    grep -q 'Quinn interop server listening=' "$quinn_log" && break
    kill -0 "$server_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  grep -q 'Quinn interop server listening=' "$quinn_log" || {
    echo 'timed out waiting for Quinn retry server' >&2
    exit 1
  }
  run_with_timeout 20 "$netz_client" "$port" "$work/quinn-ca.pem" \
    --peer=quinn --scenario=datagram --expect-retry >"$netz_log" 2>&1
  wait "$server_pid"
  server_pid=
  grep -Fq 'Quinn server sent Retry' "$quinn_log"
  grep -Fq 'netz QUIC client interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true retry=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls' "$netz_log"
  grep -Fq 'Quinn server interoperated with netz: verified=true version=1 alpn=hq-interop sni=localhost datagram=true retry=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls' "$quinn_log"
  cat "$netz_log"
  cat "$quinn_log"
}

run_proxy_fault_case() {
  local direction=$1
  local fault=$2
  local scope
  if [[ $direction == client ]]; then
    scope=netz-client-outbound
  else
    scope=netz-server-outbound
  fi
  local quinn_port proxy_port proxy_control_port
  quinn_port=$(free_udp_port)
  local quinn_log="$work/quinn-server-proxy-$direction-$fault.log"
  local netz_log="$work/netz-client-proxy-$direction-$fault.log"
  local proxy_log="$work/proxy-$direction-$fault.log"
  "$quinn_peer" server "$quinn_port" "$work/quinn-cert.pem" \
    "$work/quinn-key.pem" none >"$quinn_log" 2>&1 &
  server_pid=$!
  : >"$netz_log"
  for _ in $(seq 1 200); do
    grep -q 'Quinn interop server listening=' "$quinn_log" && break
    kill -0 "$server_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  grep -q 'Quinn interop server listening=' "$quinn_log" || {
    echo 'timed out waiting for Quinn proxy-fault server' >&2
    exit 1
  }
  python3 "$repo_root/tools/interop/udp_fault_proxy.py" \
    "--server-port=$quinn_port" "--fault=$fault" \
    "--direction=$direction" "--scope=$scope" \
    >"$proxy_log" 2>&1 &
  proxy_pid=$!
  proxy_port=
  proxy_control_port=
  for _ in $(seq 1 200); do
    proxy_port=$(sed -n 's/^UDP_FAULT_PROXY_PORT=//p' "$proxy_log" | head -1)
    proxy_control_port=$(sed -n 's/^UDP_FAULT_CONTROL_PORT=//p' \
      "$proxy_log" | head -1)
    if [[ -n $proxy_port && -n $proxy_control_port ]]; then
      break
    fi
    kill -0 "$proxy_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  if [[ -z $proxy_port || -z $proxy_control_port ]]; then
    echo 'timed out waiting for the UDP fault proxy' >&2
    exit 1
  fi
  local proxy_summary
  proxy_summary=$(python3 - "$proxy_control_port" "$netz_client" \
    "$proxy_port" "$work/quinn-ca.pem" "$netz_log" <<'PY'
import socket
import subprocess
import sys

control_port = int(sys.argv[1])
client = sys.argv[2]
port = sys.argv[3]
ca = sys.argv[4]
log_path = sys.argv[5]
with socket.create_connection(("127.0.0.1", control_port), timeout=10) as control:
    control.sendall(b"arm-once\n")
    reply = control.recv(64)
    if reply != b"armed\n":
        raise SystemExit(f"unexpected proxy arm reply: {reply!r}")
    with open(log_path, "w") as output:
        completed = subprocess.run(
            [client, port, ca, "--peer=quinn", "--scenario=datagram"],
            stdout=output,
            stderr=subprocess.STDOUT,
            timeout=20,
        )
    control.sendall(b"stop\n")
    summary = control.recv(4096).decode()
    if not summary.startswith("stopped "):
        raise SystemExit(f"unexpected proxy stop reply: {summary!r}")
    print(summary[len("stopped "):].strip())
    sys.exit(completed.returncode)
PY
)
  wait "$proxy_pid"
  proxy_pid=
  wait "$server_pid"
  server_pid=
  case $fault in
    loss) grep -Eq 'dropped=[1-9][0-9]*' <<<"$proxy_summary" ;;
    corrupt) grep -Eq 'corrupted=[1-9][0-9]*' <<<"$proxy_summary" ;;
    reorder) grep -Eq 'reordered=[1-9][0-9]*' <<<"$proxy_summary" ;;
  esac
  grep -Fq 'netz QUIC client interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls' "$netz_log"
  grep -Fq 'Quinn server interoperated with netz: verified=true version=1 alpn=hq-interop sni=localhost datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes=1171 quinn_boundary_bytes=55 oversized_rejected=true stream_sibling=4 peer_close=57 client_io=zio-std-io server_io=quinn-tokio-rustls' "$quinn_log"
  echo "proxy fault passed: direction=$direction fault=$fault $proxy_summary"
  cat "$netz_log"
  cat "$quinn_log"
}

run_quinn_nat_rebinding_case() {
  local port
  port=$(free_udp_port)
  local netz_log="$work/netz-server-nat-rebinding.log"
  local quinn_log="$work/quinn-client-nat-rebinding.log"
  "$netz_server" "$port" quinn_nat_rebinding >"$netz_log" 2>&1 &
  server_pid=$!
  : >"$quinn_log"
  for _ in $(seq 1 200); do
    grep -q 'netz QUIC interop server listening' "$netz_log" && break
    kill -0 "$server_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  grep -q 'netz QUIC interop server listening' "$netz_log" || {
    echo 'timed out waiting for netz NAT rebinding server' >&2
    exit 1
  }
  run_with_timeout 20 "$quinn_peer" nat-rebinding-client "$port" \
    "$work/netz-ca.pem" >"$quinn_log" 2>&1
  wait "$server_pid"
  server_pid=
  grep -Fq 'Quinn client NAT rebinding interoperated with netz: handshake_done=true same_ip=true source_port_changed=true echo_stream=4 echo_bytes=7' "$quinn_log"
  grep -Fq 'netz QUIC NAT rebinding server interoperated with Quinn: alpn=hq-interop same_ip=true source_port_changed=true path_validation_queued=false echo_stream=4 echo_bytes=7' "$netz_log"
  cat "$quinn_log"
  cat "$netz_log"
}

run_quinn_long_run_case() {
  local port
  port=$(free_udp_port)
  local netz_log="$work/netz-server-long-run.log"
  local quinn_log="$work/quinn-client-long-run.log"
  "$netz_server" "$port" quinn_long_run >"$netz_log" 2>&1 &
  server_pid=$!
  : >"$quinn_log"
  for _ in $(seq 1 200); do
    grep -q 'netz QUIC interop server listening' "$netz_log" && break
    kill -0 "$server_pid" 2>/dev/null || exit 1
    sleep 0.05
  done
  grep -q 'netz QUIC interop server listening' "$netz_log" || {
    echo 'timed out waiting for netz long-run server' >&2
    exit 1
  }
  run_with_timeout 60 "$quinn_peer" long-run-client "$port" \
    "$work/netz-ca.pem" >"$quinn_log" 2>&1
  wait "$server_pid"
  server_pid=
  grep -Fq 'Quinn client long-run interoperated with netz: iterations=64 echo_bytes=512' "$quinn_log"
  grep -Fq 'netz QUIC long-run server interoperated with Quinn: alpn=hq-interop iterations=64 echo_bytes=512' "$netz_log"
  cat "$quinn_log"
  cat "$netz_log"
}

run_netz_client_case datagram none
run_quinn_client_case quinn_datagram none
run_netz_client_case datagram_loss loss
run_quinn_client_case quinn_datagram_loss loss
run_netz_client_case datagram_reorder reorder
run_quinn_client_case quinn_datagram_reorder reorder
run_netz_client_retry_case
run_quinn_nat_rebinding_case
run_quinn_long_run_case
run_proxy_fault_case client loss
run_proxy_fault_case server loss
run_proxy_fault_case server corrupt
run_proxy_fault_case client reorder
run_proxy_fault_case server reorder
