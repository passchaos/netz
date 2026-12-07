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

client=${1:?netz client executable path}
server=${2:?netz server executable path}
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
manifest="$repo_root/tools/hyper_http1_body/Cargo.toml"
hyper="$repo_root/tools/hyper_http1_body/target/release/netz-hyper-http1-interop"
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

cat >"$work/cert.pem" <<'EOF'
-----BEGIN CERTIFICATE-----
MIIBMDCB1qADAgECAgISNDAKBggqhkjOPQQDAjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwHhcNMjYwMTAxMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARawLjuCeZXZ7tsfTRAu+FcuRLUr+ELbhoX/6Hs0fLlSZe0NNZYPUqZa65oYGMMs9Ud19Qc/RZMzn4vZv5+EakUoxgwFjAUBgNVHREEDTALgglsb2NhbGhvc3QwCgYIKoZIzj0EAwIDSQAwRgIhAJFAj+UlV/FOGaVRnB/9l7wXgSet0zn4CdgFIckqC1hEAiEApPR1fJT2M9PVNn3fwdZBboKEoWrUYLVy6sMvbrhNjKU=
-----END CERTIFICATE-----
EOF
cat >"$work/key.pem" <<'EOF'
-----BEGIN EC PRIVATE KEY-----
MDECAQEEIBI0VniavN7xI0VniavN7xI0VniavN7xI0VniavN7xI0oAoGCCqGSM49AwEH
-----END EC PRIVATE KEY-----
EOF

cargo build --release --offline --locked \
  --manifest-path "$manifest" \
  --bin netz-hyper-http1-interop

free_tcp_port() {
  python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

port=$(free_tcp_port)
"$hyper" server "$port" >"$work/hyper-server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'Hyper HTTP/1 interop server listening' \
      "$work/hyper-server.log"; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/hyper-server.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! grep -q 'Hyper HTTP/1 interop server listening' \
    "$work/hyper-server.log"; then
  echo 'timed out waiting for Hyper HTTP/1 server' >&2
  cat "$work/hyper-server.log" >&2
  exit 1
fi
if ! run_with_timeout 10 "$client" "$port" \
    >"$work/netz-client.log" 2>&1; then
  cat "$work/netz-client.log" >&2
  cat "$work/hyper-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
cat "$work/netz-client.log"
grep -Fq 'netz HTTP/1 client parsed Hyper quoted Transfer-Encoding: transport=cleartext aggregate=true streaming=true following_request=true' "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client observed Hyper 100 Continue: transport=cleartext interim=1 body=11 response_body=15' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client observed Hyper informational responses: transport=cleartext statuses=103,102 headers=2 final=200 body=19' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client sent extension method to Hyper: transport=cleartext method=PURGE response_body=15' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client handled Hyper/Tokio Expect boundaries: transport=cleartext informational=103,100 early_final=417 body_sent=0 connection_reusable=false' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client interoperated with Hyper CONNECT tunnel: transport=cleartext buffered_server_bytes=18 client_bytes=17 reply_bytes=18' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client interoperated with Hyper generic Upgrade: transport=cleartext buffered_server_bytes=19 client_bytes=18 reply_bytes=19' \
  "$work/netz-client.log"
grep -Fq \
  'response_head_timeout=5000ms' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 pool reused Hyper connection through redirect: transport=cleartext requests=4 redirects=1 idle=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/1 client followed Hyper redirect: transport=cleartext status=200 redirects=1 method=POST->GET credentials=same-origin' \
  "$work/netz-client.log"
grep -Fq \
  'Hyper/Tokio HTTP/1 fixture verified netz extension method, informational, Expect, CONNECT, Upgrade, redirect, and pooled reuse boundaries: extension=PURGE observed=103,102 expect=103,100 early_final=417 body_sent=0 tunnel_bytes=17/18 upgrade_bytes=18/19 redirect=303/POST-to-GET pooled_requests=4 pooled_redirect=303 pooled_connections=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/hyper-server.log"
echo 'Hyper HTTP/1 server -> netz client interop passed'

port=$(free_tcp_port)
"$server" "$port" >"$work/netz-server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'netz HTTP/1 Hyper interop server listening' \
      "$work/netz-server.log"; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/netz-server.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! grep -q 'netz HTTP/1 Hyper interop server listening' \
    "$work/netz-server.log"; then
  echo 'timed out waiting for netz HTTP/1 server' >&2
  cat "$work/netz-server.log" >&2
  exit 1
fi
if ! run_with_timeout 10 "$hyper" client "$port" \
    >"$work/hyper-client.log" 2>&1; then
  cat "$work/hyper-client.log" >&2
  cat "$work/netz-server.log" >&2
  exit 1
fi
cat "$work/hyper-client.log"
wait "$server_pid"
server_pid=
grep -Fq \
  'Hyper HTTP/1 client interoperated with netz: status=201 body=13 trailers=1' \
  "$work/hyper-client.log"
grep -Fq \
  'Hyper HTTP/1 client sent extension method to netz: method=PURGE response_body=14' \
  "$work/hyper-client.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz 100 Continue: interim=1 body=12 response_body=14' \
  "$work/hyper-client.log"
grep -Fq \
  'transport=cleartext method=POST body=13 trailers=1 status=201 response_body=13 response_trailers=1' \
  "$work/netz-server.log"
grep -Fq \
  'netz HTTP/1 server accepted Hyper extension method: transport=cleartext method=PURGE response_body=14' \
  "$work/netz-server.log"
grep -Fq \
  'netz HTTP/1 server completed Hyper Expect exchange: transport=cleartext interim=1 body=12 response_body=14' \
  "$work/netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz graceful drain: active_response=true connection_close=true next_request=false' \
  "$work/hyper-client.log"
grep -Fq \
  'netz HTTP/1 server gracefully drained Hyper: transport=cleartext active_response=true connection_close=true next_request=false' \
  "$work/netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client interoperated with netz CONNECT tunnel: server_preface=17 client_bytes=18 reply_bytes=17' \
  "$work/hyper-client.log"
grep -Fq \
  'netz HTTP/1 server interoperated with Hyper CONNECT tunnel: transport=cleartext server_preface=17 client_bytes=18 reply_bytes=17' \
  "$work/netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client interoperated with netz generic Upgrade: protocol=netz-test server_preface=18 client_bytes=19 reply_bytes=18 client_io=hyper-tokio server_io=zio-std-io' \
  "$work/hyper-client.log"
grep -Fq \
  'netz HTTP/1 server interoperated with Hyper generic Upgrade: transport=cleartext protocol=netz-test server_preface=18 client_bytes=19 reply_bytes=18 client_io=hyper-tokio server_io=zio-std-io' \
  "$work/netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz reject connection-control trailer: field=connection response=false' \
  "$work/hyper-client.log"
grep -Fq \
  'netz HTTP/1 server rejected Hyper connection-control trailer: transport=cleartext field=connection error=InvalidTrailer' \
  "$work/netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz reject unnegotiated response trailers: request_te=false response=false' \
  "$work/hyper-client.log"
grep -Fq \
  'netz HTTP/1 server rejected unnegotiated response trailers: transport=cleartext request_te=false bytes_written=0 error=InvalidTrailer' \
  "$work/netz-server.log"
echo 'Hyper HTTP/1 client -> netz server interop passed'

port=$(free_tcp_port)
"$hyper" server "$port" "$work/cert.pem" "$work/key.pem" \
  >"$work/tls-hyper-server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'Hyper HTTP/1 interop server listening' \
      "$work/tls-hyper-server.log"; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/tls-hyper-server.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! run_with_timeout 10 "$client" "$port" "$work/cert.pem" \
    >"$work/tls-netz-client.log" 2>&1; then
  cat "$work/tls-netz-client.log" >&2
  cat "$work/tls-hyper-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'netz HTTP/1 client interoperated with Hyper: transport=tls status=201 body=14 trailers=1' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 client handled Hyper/Tokio Expect boundaries: transport=tls informational=103,100 early_final=417 body_sent=0 connection_reusable=false' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 client observed Hyper informational responses: transport=tls statuses=103,102 headers=2 final=200 body=19' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 client sent extension method to Hyper: transport=tls method=PURGE response_body=15' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 client interoperated with Hyper CONNECT tunnel: transport=tls buffered_server_bytes=18 client_bytes=17 reply_bytes=18' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 client interoperated with Hyper generic Upgrade: transport=tls buffered_server_bytes=19 client_bytes=18 reply_bytes=19' \
  "$work/tls-netz-client.log"
grep -Fq \
  'response_head_timeout=5000ms' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 pool reused Hyper connection through redirect: transport=tls requests=4 redirects=1 idle=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/1 client followed Hyper redirect: transport=tls status=200 redirects=1 method=POST->GET credentials=same-origin' \
  "$work/tls-netz-client.log"
grep -Fq \
  'Hyper/Tokio HTTP/1 fixture verified netz extension method, informational, Expect, CONNECT, Upgrade, redirect, and pooled reuse boundaries: extension=PURGE observed=103,102 expect=103,100 early_final=417 body_sent=0 tunnel_bytes=17/18 upgrade_bytes=18/19 redirect=303/POST-to-GET pooled_requests=4 pooled_redirect=303 pooled_connections=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-hyper-server.log"
grep -Fq \
  'rustls HTTP/1 server sent TLS KeyUpdate request' \
  "$work/tls-hyper-server.log"
grep -Fq \
  'netz HTTP/1 client interoperated with rustls KeyUpdate: received=1 sent=1 next_request=true' \
  "$work/tls-netz-client.log"
cat "$work/tls-netz-client.log"
grep -Fq 'netz HTTP/1 client parsed Hyper quoted Transfer-Encoding: transport=tls aggregate=true streaming=true following_request=true' "$work/tls-netz-client.log"
echo 'Hyper HTTPS server -> netz client interop passed'

port=$(free_tcp_port)
"$server" "$port" --tls >"$work/tls-netz-server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'netz HTTP/1 Hyper interop server listening' \
      "$work/tls-netz-server.log"; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/tls-netz-server.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! run_with_timeout 10 "$hyper" client "$port" "$work/cert.pem" \
    >"$work/tls-hyper-client.log" 2>&1; then
  cat "$work/tls-hyper-client.log" >&2
  cat "$work/tls-netz-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'netz HTTP/1 server interoperated with Hyper: transport=tls method=POST body=13 trailers=1 status=201 response_body=13 response_trailers=1' \
  "$work/tls-netz-server.log"
grep -Fq \
  'netz HTTP/1 server accepted Hyper extension method: transport=tls method=PURGE response_body=14' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client sent extension method to netz: method=PURGE response_body=14' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/1 server completed Hyper Expect exchange: transport=tls interim=1 body=12 response_body=14' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz graceful drain: active_response=true connection_close=true next_request=false' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/1 server gracefully drained Hyper: transport=tls active_response=true connection_close=true next_request=false' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client interoperated with netz CONNECT tunnel: server_preface=17 client_bytes=18 reply_bytes=17' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/1 server interoperated with Hyper CONNECT tunnel: transport=tls server_preface=17 client_bytes=18 reply_bytes=17' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client interoperated with netz generic Upgrade: protocol=netz-test server_preface=18 client_bytes=19 reply_bytes=18 client_io=hyper-tokio server_io=zio-std-io' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/1 server interoperated with Hyper generic Upgrade: transport=tls protocol=netz-test server_preface=18 client_bytes=19 reply_bytes=18 client_io=hyper-tokio server_io=zio-std-io' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz reject connection-control trailer: field=connection response=false' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/1 server rejected Hyper connection-control trailer: transport=tls field=connection error=InvalidTrailer' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/1 client observed netz reject unnegotiated response trailers: request_te=false response=false' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/1 server rejected unnegotiated response trailers: transport=tls request_te=false bytes_written=0 error=InvalidTrailer' \
  "$work/tls-netz-server.log"
cat "$work/tls-hyper-client.log"
cat "$work/tls-netz-server.log"
echo 'Hyper HTTP/1 client -> netz TLS server interop passed'
