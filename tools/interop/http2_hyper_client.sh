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
manifest="$repo_root/tools/hyper_http2_flow/Cargo.toml"
server_binary="$repo_root/tools/hyper_http2_flow/target/release/netz-hyper-http2-interop-server"
hyper_client_binary="$repo_root/tools/hyper_http2_flow/target/release/netz-hyper-http2-interop-client"
proxy_binary="$repo_root/tools/hyper_http2_flow/target/release/netz-hyper-http-connect-proxy"
work=$(mktemp -d)
server_pid=
proxy_pid=
cleanup() {
  if [[ -n "$proxy_pid" ]]; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
  fi
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

free_tcp_port() {
  python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

wait_for_server() {
  local log=$1
  local marker=$2
  for _ in $(seq 1 200); do
    if grep -q "$marker" "$log" 2>/dev/null; then
      return
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
      cat "$log" >&2
      exit 1
    fi
    sleep 0.05
  done
  echo "timed out waiting for $marker" >&2
  cat "$log" >&2
  exit 1
}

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
  --bin netz-hyper-http2-interop-server \
  --bin netz-hyper-http2-interop-client \
  --bin netz-hyper-http-connect-proxy

port=$(free_tcp_port)

"$server_binary" "$port" >"$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'Hyper HTTP/2 interop server listening' "$work/server.log" \
      2>/dev/null; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/server.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! grep -q 'Hyper HTTP/2 interop server listening' "$work/server.log" \
    2>/dev/null; then
  echo 'timed out waiting for Hyper HTTP/2 server' >&2
  cat "$work/server.log" >&2
  exit 1
fi

if ! run_with_timeout 10 "$client" "$port" \
    >"$work/netz-client.log" 2>&1; then
  cat "$work/netz-client.log" >&2
  cat "$work/server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
cat "$work/netz-client.log"
grep -Fq \
  'netz HTTP/2 client canceled flow-blocked Hyper stream and completed concurrent sibling: transport=h2c rst=CANCEL window=8192 received=8192 sibling=16384' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/2 keep-alive interoperated with Hyper: transport=h2c ack=true next_request=true' \
  "$work/netz-client.log"
grep -Fq \
  'netz HTTP/2 client drained Hyper GOAWAY: transport=h2c active_stream=9 new_request_refused=true client_io=zio-std-io server_io=hyper-tokio' \
  "$work/netz-client.log"
grep -Fq \
  'Hyper HTTP/2 server gracefully drained netz client: active_stream=9 new_request_refused=true client_io=zio-std-io server_io=hyper-tokio' \
  "$work/server.log"
echo 'Hyper HTTP/2 server -> netz client interop passed'

port=$(free_tcp_port)

"$server_binary" "$port" --pool >"$work/pool-server.log" 2>&1 &
server_pid=$!
wait_for_server "$work/pool-server.log" 'Hyper HTTP/2 interop server listening'
if ! run_with_timeout 10 "$client" "$port" --pool \
    >"$work/pool-client.log" 2>&1; then
  cat "$work/pool-client.log" >&2
  cat "$work/pool-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'netz HTTP/2 pool multiplexed Hyper batch, aggregate/streaming shared senders, active cancellation, and redirect: transport=h2c requests=15 batch=3 shared=8 streamed_bytes=196608 active_cancel=1 redirects=1 idle=1 total=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/pool-client.log"
grep -Fq \
  'Hyper HTTP/2 server completed netz pool batch, aggregate/streaming shared senders, active cancellation, and redirect reuse: requests=15 batch=3 shared=8 streamed_bytes=196608 active_cancel=1 redirects=1 connections=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/pool-server.log"
cat "$work/pool-client.log"
echo 'netz HTTP/2 pool -> Hyper h2c reuse interop passed'

port=$(free_tcp_port)
"$server_binary" "$port" --redirect >"$work/redirect-server.log" 2>&1 &
server_pid=$!
wait_for_server "$work/redirect-server.log" \
  'Hyper HTTP/2 interop server listening'
if ! run_with_timeout 10 "$client" "$port" --redirect \
    >"$work/redirect-client.log" 2>&1; then
  cat "$work/redirect-client.log" >&2
  cat "$work/redirect-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'netz HTTP/2 client followed Hyper redirect: transport=h2c status=200 redirects=1 method=POST->GET credentials=same-origin' \
  "$work/redirect-client.log"
grep -Fq \
  'Hyper HTTP/2 server verified netz redirect: status=303 method=POST-to-GET credentials=same-origin connections=2 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/redirect-server.log"
cat "$work/redirect-client.log"
echo 'netz HTTP/2 redirect -> Hyper h2c interop passed'

port=$(free_tcp_port)

"$server" "$port" >"$work/netz-server.log" 2>&1 &
server_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'netz HTTP/2 Hyper interop server listening' \
      "$work/netz-server.log" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$server_pid" 2>/dev/null; then
    cat "$work/netz-server.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! grep -q 'netz HTTP/2 Hyper interop server listening' \
    "$work/netz-server.log" 2>/dev/null; then
  echo 'timed out waiting for netz HTTP/2 server' >&2
  cat "$work/netz-server.log" >&2
  exit 1
fi

if ! run_with_timeout 10 "$hyper_client_binary" "$port" \
    >"$work/hyper-client.log" 2>&1; then
  cat "$work/hyper-client.log" >&2
  cat "$work/netz-server.log" >&2
  exit 1
fi
cat "$work/hyper-client.log"
wait "$server_pid"
server_pid=
grep -Fq \
  'Hyper HTTP/2 client interoperated with netz: status=201 body=13 trailers=1' \
  "$work/hyper-client.log"
grep -Fq \
  'Hyper HTTP/2 keep-alive interoperated with netz: ack=true next_request=true' \
  "$work/hyper-client.log"
grep -Fq \
  'Hyper HTTP/2 client observed netz concurrent handlers: fast_before_slow=true requests=2' \
  "$work/hyper-client.log"
grep -Fq \
  'Hyper HTTP/2 client canceled flow-blocked netz stream and completed concurrent sibling: rst=CANCEL window=8192 received=8192 sibling=16384' \
  "$work/hyper-client.log"
grep -Fq \
  'Hyper HTTP/2 client drained netz GOAWAY: active_stream=13 new_request_refused=true client_io=hyper-tokio server_io=zio-std-io' \
  "$work/hyper-client.log"
grep -Fq \
  'transport=h2c alpn=n/a method=POST body=13 trailers=1 status=201 response_body=13 response_trailers=1' \
  "$work/netz-server.log"
grep -Fq \
  'netz HTTP/2 server observed flow-blocked Hyper cancellation and completed concurrent sibling: transport=h2c rst=CANCEL window=8192 offered=131072 sibling=16384' \
  "$work/netz-server.log"
grep -Fq \
  'netz HTTP/2 server remained usable after Hyper keep-alive: transport=h2c next_request=true' \
  "$work/netz-server.log"
grep -Fq \
  'netz HTTP/2 server completed concurrent handler batch: transport=h2c fast_before_slow=true requests=2' \
  "$work/netz-server.log"
grep -Fq \
  'netz HTTP/2 server gracefully drained Hyper client: transport=h2c last_stream=13 new_request_refused=true client_io=hyper-tokio server_io=zio-std-io' \
  "$work/netz-server.log"
echo 'Hyper HTTP/2 client -> netz server interop passed'

port=$(free_tcp_port)
"$server_binary" "$port" "$work/cert.pem" "$work/key.pem" \
  >"$work/tls-hyper-server.log" 2>&1 &
server_pid=$!
wait_for_server "$work/tls-hyper-server.log" 'Hyper HTTP/2 interop server listening'
if ! run_with_timeout 10 "$client" "$port" "$work/cert.pem" \
    >"$work/tls-netz-client.log" 2>&1; then
  cat "$work/tls-netz-client.log" >&2
  cat "$work/tls-hyper-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'transport=tls alpn=h2 status=201 body=14 trailers=1' \
  "$work/tls-netz-client.log"
grep -Fq \
  'transport=tls rst=CANCEL window=8192 received=8192 sibling=16384' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/2 keep-alive interoperated with Hyper: transport=tls ack=true next_request=true' \
  "$work/tls-netz-client.log"
grep -Fq \
  'netz HTTP/2 client drained Hyper GOAWAY: transport=tls active_stream=9 new_request_refused=true client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-netz-client.log"
grep -Fq \
  'Hyper HTTP/2 server gracefully drained netz client: active_stream=9 new_request_refused=true client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-hyper-server.log"
grep -Fq \
  'rustls server sent TLS KeyUpdate request' \
  "$work/tls-hyper-server.log"
grep -Fq \
  'netz HTTP/2 client interoperated with rustls KeyUpdate: received=1 sent=1 next_request=true' \
  "$work/tls-netz-client.log"
cat "$work/tls-netz-client.log"
echo 'Hyper TLS HTTP/2 server -> netz client interop passed'

port=$(free_tcp_port)
proxy_port=$(free_tcp_port)
"$server_binary" "$port" "$work/cert.pem" "$work/key.pem" \
  >"$work/tls-proxy-origin.log" 2>&1 &
server_pid=$!
wait_for_server "$work/tls-proxy-origin.log" \
  'Hyper HTTP/2 interop server listening'
"$proxy_binary" "$proxy_port" >"$work/hyper-proxy.log" 2>&1 &
proxy_pid=$!
for _ in $(seq 1 200); do
  if grep -q 'Hyper CONNECT proxy listening' "$work/hyper-proxy.log" \
      2>/dev/null; then
    break
  fi
  if ! kill -0 "$proxy_pid" 2>/dev/null; then
    cat "$work/hyper-proxy.log" >&2
    exit 1
  fi
  sleep 0.05
done
if ! grep -q 'Hyper CONNECT proxy listening' "$work/hyper-proxy.log" \
    2>/dev/null; then
  echo 'timed out waiting for Hyper CONNECT proxy' >&2
  cat "$work/hyper-proxy.log" >&2
  exit 1
fi
if ! run_with_timeout 10 "$client" "$port" "$work/cert.pem" \
    --proxy "$proxy_port" >"$work/tls-proxy-client.log" 2>&1; then
  cat "$work/tls-proxy-client.log" >&2
  cat "$work/hyper-proxy.log" >&2
  cat "$work/tls-proxy-origin.log" >&2
  exit 1
fi
if ! wait "$server_pid"; then
  server_pid=
  cat "$work/tls-proxy-client.log" >&2
  cat "$work/hyper-proxy.log" >&2
  cat "$work/tls-proxy-origin.log" >&2
  exit 1
fi
server_pid=
if ! wait "$proxy_pid"; then
  proxy_pid=
  cat "$work/tls-proxy-client.log" >&2
  cat "$work/hyper-proxy.log" >&2
  cat "$work/tls-proxy-origin.log" >&2
  exit 1
fi
proxy_pid=
grep -Fq \
  "netz HTTP/2 client tunneled Hyper TLS through Hyper CONNECT proxy: origin=localhost:$port proxy_authorization=isolated deadline=single client_io=zio-std-io proxy_io=hyper-tokio server_io=hyper-tokio" \
  "$work/tls-proxy-client.log"
grep -Fq \
  "Hyper CONNECT proxy tunneled netz TLS HTTP/2: authority=localhost:$port proxy_authorization=true client_io=zio-std-io proxy_io=hyper-tokio" \
  "$work/hyper-proxy.log"
grep -Fq \
  'Hyper HTTP/2 server gracefully drained netz client: active_stream=9 new_request_refused=true client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-proxy-origin.log"
cat "$work/tls-proxy-client.log"
cat "$work/hyper-proxy.log"
echo 'netz TLS HTTP/2 client -> Hyper CONNECT proxy -> Hyper server interop passed'

port=$(free_tcp_port)
"$server_binary" "$port" "$work/cert.pem" "$work/key.pem" --pool \
  >"$work/tls-pool-server.log" 2>&1 &
server_pid=$!
wait_for_server "$work/tls-pool-server.log" \
  'Hyper HTTP/2 interop server listening'
if ! run_with_timeout 10 "$client" "$port" "$work/cert.pem" --pool \
    >"$work/tls-pool-client.log" 2>&1; then
  cat "$work/tls-pool-client.log" >&2
  cat "$work/tls-pool-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'netz HTTP/2 pool multiplexed Hyper batch, aggregate/streaming shared senders, active cancellation, and redirect: transport=tls requests=15 batch=3 shared=8 streamed_bytes=196608 active_cancel=1 redirects=1 idle=1 total=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-pool-client.log"
grep -Fq \
  'Hyper HTTP/2 server completed netz pool batch, aggregate/streaming shared senders, active cancellation, and redirect reuse: requests=15 batch=3 shared=8 streamed_bytes=196608 active_cancel=1 redirects=1 connections=1 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-pool-server.log"
cat "$work/tls-pool-client.log"
echo 'netz HTTP/2 pool -> Hyper TLS reuse interop passed'

port=$(free_tcp_port)
"$server_binary" "$port" "$work/cert.pem" "$work/key.pem" --redirect \
  >"$work/tls-redirect-server.log" 2>&1 &
server_pid=$!
wait_for_server "$work/tls-redirect-server.log" \
  'Hyper HTTP/2 interop server listening'
if ! run_with_timeout 10 "$client" "$port" "$work/cert.pem" --redirect \
    >"$work/tls-redirect-client.log" 2>&1; then
  cat "$work/tls-redirect-client.log" >&2
  cat "$work/tls-redirect-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'netz HTTP/2 client followed Hyper redirect: transport=tls status=200 redirects=1 method=POST->GET credentials=same-origin' \
  "$work/tls-redirect-client.log"
grep -Fq \
  'Hyper HTTP/2 server verified netz redirect: status=303 method=POST-to-GET credentials=same-origin connections=2 client_io=zio-std-io server_io=hyper-tokio' \
  "$work/tls-redirect-server.log"
cat "$work/tls-redirect-client.log"
echo 'netz HTTP/2 redirect -> Hyper TLS interop passed'

port=$(free_tcp_port)
"$server" "$port" --tls >"$work/tls-netz-server.log" 2>&1 &
server_pid=$!
wait_for_server "$work/tls-netz-server.log" \
  'netz HTTP/2 Hyper interop server listening'
if ! run_with_timeout 10 "$hyper_client_binary" "$port" "$work/cert.pem" \
    >"$work/tls-hyper-client.log" 2>&1; then
  cat "$work/tls-hyper-client.log" >&2
  cat "$work/tls-netz-server.log" >&2
  exit 1
fi
wait "$server_pid"
server_pid=
grep -Fq \
  'transport=tls alpn=h2 method=POST body=13 trailers=1 status=201 response_body=13 response_trailers=1' \
  "$work/tls-netz-server.log"
grep -Fq \
  'transport=tls rst=CANCEL window=8192 offered=131072 sibling=16384' \
  "$work/tls-netz-server.log"
grep -Fq \
  'Hyper HTTP/2 keep-alive interoperated with netz: ack=true next_request=true' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'Hyper HTTP/2 client observed netz concurrent handlers: fast_before_slow=true requests=2' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'Hyper HTTP/2 client drained netz GOAWAY: active_stream=13 new_request_refused=true client_io=hyper-tokio server_io=zio-std-io' \
  "$work/tls-hyper-client.log"
grep -Fq \
  'netz HTTP/2 server remained usable after Hyper keep-alive: transport=tls next_request=true' \
  "$work/tls-netz-server.log"
grep -Fq \
  'netz HTTP/2 server completed concurrent handler batch: transport=tls fast_before_slow=true requests=2' \
  "$work/tls-netz-server.log"
grep -Fq \
  'netz HTTP/2 server gracefully drained Hyper client: transport=tls last_stream=13 new_request_refused=true client_io=hyper-tokio server_io=zio-std-io' \
  "$work/tls-netz-server.log"
grep -Fq \
  'netz HTTP/2 server interoperated with rustls KeyUpdate: sent=1 received=1 next_request=true' \
  "$work/tls-netz-server.log"
cat "$work/tls-hyper-client.log"
cat "$work/tls-netz-server.log"
echo 'Hyper HTTP/2 client -> netz TLS server interop passed'
