//! Runnable example and benchmark executable specifications.

pub const Spec = struct {
    exe_name: []const u8,
    path: []const u8,
    run_step: []const u8,
    description: []const u8,
};

pub const specs = [_]Spec{
    // HTTP/1.1 examples
    .{
        .exe_name = "netz-http1-hello",
        .path = "examples/http/http1_hello.zig",
        .run_step = "run-http1-hello",
        .description = "Run the HTTP/1 local client/server example",
    },
    .{
        .exe_name = "netz-http1-continue",
        .path = "examples/http/http1_continue.zig",
        .run_step = "run-http1-continue",
        .description = "Run the HTTP/1 Expect: 100-continue example",
    },
    .{
        .exe_name = "netz-http1-continue-rejected",
        .path = "examples/http/http1_continue_rejected.zig",
        .run_step = "run-http1-continue-rejected",
        .description = "Answer an Expect: 100-continue request with a final 417",
    },
    .{
        .exe_name = "netz-http1-upgrade",
        .path = "examples/http/http1_upgrade.zig",
        .run_step = "run-http1-upgrade",
        .description = "Run the HTTP/1.1 generic Upgrade tunnel example",
    },
    .{
        .exe_name = "netz-http1-pipeline",
        .path = "examples/http/http1_pipeline.zig",
        .run_step = "run-http1-pipeline",
        .description = "Run the HTTP/1.1 pipelining batch example",
    },
    .{
        .exe_name = "netz-http1-connect-tunnel",
        .path = "examples/http/http1_connect_tunnel.zig",
        .run_step = "run-http1-connect-tunnel",
        .description = "Run the HTTP/1.1 CONNECT tunnel example",
    },
    .{
        .exe_name = "netz-http1-respond-close",
        .path = "examples/http/http1_respond_close.zig",
        .run_step = "run-http1-respond-close",
        .description = "Run the HTTP/1 failed-read respondAndClose example",
    },
    .{
        .exe_name = "netz-http1-forward-proxy",
        .path = "examples/http/http1_forward_proxy.zig",
        .run_step = "run-http1-forward-proxy",
        .description = "Run the absolute-form HTTP/1.1 forward proxy example",
    },
    .{
        .exe_name = "netz-http1-connect-udp",
        .path = "examples/http/http1_connect_udp.zig",
        .run_step = "run-http1-connect-udp",
        .description = "Run the RFC 9298 CONNECT-UDP relay example over HTTP/1.1",
    },
    .{
        .exe_name = "netz-http1-connect-udp-denied",
        .path = "examples/http/http1_connect_udp_denied.zig",
        .run_step = "run-http1-connect-udp-denied",
        .description = "Reject a CONNECT-UDP upgrade and reconnect over HTTP/1.1",
    },
    .{
        .exe_name = "netz-http1-connect-ip",
        .path = "examples/http/http1_connect_ip.zig",
        .run_step = "run-http1-connect-ip",
        .description = "Run the RFC 9484 CONNECT-IP tunnel example over TLS HTTP/1.1",
    },
    .{
        .exe_name = "netz-http1-connect-ip-denied",
        .path = "examples/http/http1_connect_ip_denied.zig",
        .run_step = "run-http1-connect-ip-denied",
        .description = "Reject a CONNECT-IP upgrade and reconnect over TLS HTTP/1.1",
    },
    .{
        .exe_name = "netz-http-large-body-stream",
        .path = "examples/http/large_body_stream.zig",
        .run_step = "run-http-large-body-stream",
        .description = "Stream a 20 MiB response above the buffered body cap",
    },
    .{
        .exe_name = "netz-http-duplex",
        .path = "examples/http/http_duplex.zig",
        .run_step = "run-http-duplex",
        .description = "Stream a request body and response through the unified HTTP duplex handle",
    },
    .{
        .exe_name = "netz-http-streaming",
        .path = "examples/http/streaming.zig",
        .run_step = "run-http-streaming",
        .description = "Stream HTTP/1.1 request and response bodies incrementally",
    },
    .{
        .exe_name = "netz-http-chunked",
        .path = "examples/http/chunked_upload.zig",
        .run_step = "run-http-chunked",
        .description = "Upload and download chunked HTTP/1.1 bodies with trailers",
    },

    // HTTP/2 examples
    .{
        .exe_name = "netz-http2-h2c",
        .path = "examples/http/http2_h2c.zig",
        .run_step = "run-http2-h2c",
        .description = "Run the HTTP/2 h2c local client/server example",
    },
    .{
        .exe_name = "netz-http2-h2c-upgrade",
        .path = "examples/http/http2_h2c_upgrade.zig",
        .run_step = "run-http2-h2c-upgrade",
        .description = "Run the HTTP/2 h2c HTTP/1.1 Upgrade example",
    },
    .{
        .exe_name = "netz-http2-connect-tunnel",
        .path = "examples/http/http2_connect_tunnel.zig",
        .run_step = "run-http2-connect-tunnel",
        .description = "Run the traditional HTTP/2 CONNECT tunnel example",
    },
    .{
        .exe_name = "netz-http2-push",
        .path = "examples/http/http2_push.zig",
        .run_step = "run-http2-push",
        .description = "Run the HTTP/2 h2c server-push example",
    },
    .{
        .exe_name = "netz-http2-push-cancel",
        .path = "examples/http/http2_push_cancel.zig",
        .run_step = "run-http2-push-cancel",
        .description = "Cancel an HTTP/2 pushed stream with RST_STREAM",
    },
    .{
        .exe_name = "netz-http2-goaway",
        .path = "examples/http/http2_goaway.zig",
        .run_step = "run-http2-goaway",
        .description = "Run the HTTP/2 server GOAWAY graceful-shutdown example",
    },
    .{
        .exe_name = "netz-http2-client-goaway",
        .path = "examples/http/http2_client_goaway.zig",
        .run_step = "run-http2-client-goaway",
        .description = "Send GOAWAY from the HTTP/2 client and observe it",
    },
    .{
        .exe_name = "netz-http2-duplex",
        .path = "examples/http/http2_duplex.zig",
        .run_step = "run-http2-duplex",
        .description = "Run unified duplex request/response streaming over h2c",
    },
    .{
        .exe_name = "netz-http2-streaming",
        .path = "examples/http/http2_streaming.zig",
        .run_step = "run-http2-streaming",
        .description = "Run incremental HTTP/2 request bodies with trailers",
    },
    .{
        .exe_name = "netz-http2-duplex-stream",
        .path = "examples/http/http2_duplex_stream.zig",
        .run_step = "run-http2-duplex-stream",
        .description = "Run true HTTP/2 duplex request/response streaming",
    },
    .{
        .exe_name = "netz-http2-priority",
        .path = "examples/http/http2_priority.zig",
        .run_step = "run-http2-priority",
        .description = "Run the HTTP/2 RFC 9218 PRIORITY_UPDATE example",
    },
    .{
        .exe_name = "netz-http2-serve",
        .path = "examples/http/http2_serve.zig",
        .run_step = "run-http2-serve",
        .description = "Run the HTTP/2 bounded serveConnection handler loop",
    },
    .{
        .exe_name = "netz-http2-serve-until",
        .path = "examples/http/http2_serve_until.zig",
        .run_step = "run-http2-serve-until",
        .description = "Run the multi-connection HTTP/2 serveUntil loop",
    },
    .{
        .exe_name = "netz-http2-serve-concurrent",
        .path = "examples/http/http2_serve_concurrent.zig",
        .run_step = "run-http2-serve-concurrent",
        .description = "Run the bounded HTTP/2 serveConcurrent accept loop",
    },
    .{
        .exe_name = "netz-http2-concurrent",
        .path = "examples/http/http2_concurrent.zig",
        .run_step = "run-http2-concurrent",
        .description = "Run concurrent HTTP/2 stream handlers on one connection",
    },
    .{
        .exe_name = "netz-http2-connect-udp",
        .path = "examples/http/http2_connect_udp.zig",
        .run_step = "run-http2-connect-udp",
        .description = "Run the RFC 9298 CONNECT-UDP relay example over HTTP/2",
    },
    .{
        .exe_name = "netz-http2-connect-udp-denied",
        .path = "examples/http/http2_connect_udp_denied.zig",
        .run_step = "run-http2-connect-udp-denied",
        .description = "Deny one CONNECT-UDP target and reuse the HTTP/2 connection",
    },
    .{
        .exe_name = "netz-http2-connect-ip",
        .path = "examples/http/http2_connect_ip.zig",
        .run_step = "run-http2-connect-ip",
        .description = "Run the RFC 9484 CONNECT-IP tunnel example over TLS HTTP/2",
    },
    .{
        .exe_name = "netz-http2-connect-ip-denied",
        .path = "examples/http/http2_connect_ip_denied.zig",
        .run_step = "run-http2-connect-ip-denied",
        .description = "Deny one CONNECT-IP scope and reuse the HTTP/2 connection",
    },

    // HTTP/3 examples
    .{
        .exe_name = "netz-http3-multipath",
        .path = "examples/http/h3_multipath.zig",
        .run_step = "run-http3-multipath",
        .description = "Carry concurrent HTTP/3 requests over two independent QUIC paths",
    },
    .{
        .exe_name = "netz-http3-handshake",
        .path = "examples/http/http3_handshake.zig",
        .run_step = "run-http3-handshake",
        .description = "Run the local HTTP/3 client/server handshake example",
    },
    .{
        .exe_name = "netz-http3-push",
        .path = "examples/http/http3_push.zig",
        .run_step = "run-http3-push",
        .description = "Run the HTTP/3 server-push example",
    },
    .{
        .exe_name = "netz-http3-0rtt",
        .path = "examples/http/http3_0rtt.zig",
        .run_step = "run-http3-0rtt",
        .description = "Run the HTTP/3 0-RTT early-request example",
    },
    .{
        .exe_name = "netz-http3-0rtt-rejected",
        .path = "examples/http/http3_0rtt_rejected.zig",
        .run_step = "run-http3-0rtt-rejected",
        .description = "Run the HTTP/3 0-RTT rejection and 1-RTT replay example",
    },
    .{
        .exe_name = "netz-http3-0rtt-too-early",
        .path = "examples/http/http3_0rtt_too_early.zig",
        .run_step = "run-http3-0rtt-too-early",
        .description = "Run the HTTP/3 425 Too Early and 1-RTT replay example",
    },
    .{
        .exe_name = "netz-http3-goaway",
        .path = "examples/http/http3_goaway.zig",
        .run_step = "run-http3-goaway",
        .description = "Run the HTTP/3 server GOAWAY graceful-shutdown example",
    },
    .{
        .exe_name = "netz-http3-client-goaway",
        .path = "examples/http/http3_client_goaway.zig",
        .run_step = "run-http3-client-goaway",
        .description = "Run the HTTP/3 client GOAWAY push-bound example",
    },
    .{
        .exe_name = "netz-http3-duplex",
        .path = "examples/http/http3_duplex.zig",
        .run_step = "run-http3-duplex",
        .description = "Run unified duplex request/response streaming over HTTP/3",
    },
    .{
        .exe_name = "netz-http3-push-cancel",
        .path = "examples/http/http3_push_cancel.zig",
        .run_step = "run-http3-push-cancel",
        .description = "Run the HTTP/3 PUSH_PROMISE/CANCEL_PUSH example",
    },
    .{
        .exe_name = "netz-http3-priority",
        .path = "examples/http/http3_priority.zig",
        .run_step = "run-http3-priority",
        .description = "Run the HTTP/3 RFC 9218 PRIORITY_UPDATE example",
    },
    .{
        .exe_name = "netz-http3-endpoint-handlers",
        .path = "examples/http/http3_endpoint_handlers.zig",
        .run_step = "run-http3-endpoint-handlers",
        .description = "Run the multi-connection HTTP/3 handler supervisor",
    },
    .{
        .exe_name = "netz-http3-endpoint-stream",
        .path = "examples/http/http3_endpoint_stream.zig",
        .run_step = "run-http3-endpoint-stream",
        .description = "Run the session-level HTTP/3 endpoint streaming echo",
    },
    .{
        .exe_name = "netz-http3-fetch",
        .path = "examples/http/http3_fetch.zig",
        .run_step = "run-http3-fetch",
        .description = "Fetch the default public endpoint over HTTP/3",
    },
    .{
        .exe_name = "netz-http3-connect-udp",
        .path = "examples/http/http3_connect_udp.zig",
        .run_step = "run-http3-connect-udp",
        .description = "Run the RFC 9298 CONNECT-UDP relay example over HTTP/3",
    },
    .{
        .exe_name = "netz-http3-connect-udp-dispatcher",
        .path = "examples/http/http3_connect_udp_dispatcher.zig",
        .run_step = "run-http3-connect-udp-dispatcher",
        .description = "Relay CONNECT-UDP through the shared H3 endpoint dispatcher",
    },
    .{
        .exe_name = "netz-http3-connect-udp-denied",
        .path = "examples/http/http3_connect_udp_denied.zig",
        .run_step = "run-http3-connect-udp-denied",
        .description = "Deny one CONNECT-UDP target and reuse the H3 connection",
    },
    .{
        .exe_name = "netz-http3-connect-ip",
        .path = "examples/http/http3_connect_ip.zig",
        .run_step = "run-http3-connect-ip",
        .description = "Run the RFC 9484 CONNECT-IP tunnel example over HTTP/3",
    },
    .{
        .exe_name = "netz-http3-connect-ip-dispatcher",
        .path = "examples/http/http3_connect_ip_dispatcher.zig",
        .run_step = "run-http3-connect-ip-dispatcher",
        .description = "Drive CONNECT-IP through the shared H3 endpoint dispatcher",
    },
    .{
        .exe_name = "netz-http3-connect-ip-denied",
        .path = "examples/http/http3_connect_ip_denied.zig",
        .run_step = "run-http3-connect-ip-denied",
        .description = "Deny one CONNECT-IP scope and reuse the H3 connection",
    },
    .{
        .exe_name = "netz-http3-mutual-tls",
        .path = "examples/http/http3_mutual_tls.zig",
        .run_step = "run-http3-mutual-tls",
        .description = "Run the HTTP/3 mutual TLS client-certificate example",
    },

    // gRPC examples
    .{
        .exe_name = "netz-grpc-h2c",
        .path = "examples/grpc/grpc_h2c.zig",
        .run_step = "run-grpc-h2c",
        .description = "Run a local gRPC unary call over HTTP/2 h2c",
    },

    // Unified HTTP client, pool and policy examples
    .{
        .exe_name = "netz-http-unified-client",
        .path = "examples/http/unified_client.zig",
        .run_step = "run-http-unified-client",
        .description = "Run the unified HTTP client and pool against a local HTTP/1 server",
    },
    .{
        .exe_name = "netz-http-client-forms",
        .path = "examples/http/client_forms.zig",
        .run_step = "run-http-client-forms",
        .description = "Build query strings, POST URL-encoded forms, and send HEAD requests",
    },
    .{
        .exe_name = "netz-http-client-auth",
        .path = "examples/http/client_auth.zig",
        .run_step = "run-http-client-auth",
        .description = "Send Bearer and Basic Authorization headers and handle 401 challenges",
    },
    .{
        .exe_name = "netz-http-client-json",
        .path = "examples/http/client_json.zig",
        .run_step = "run-http-client-json",
        .description = "Send and parse JSON request and response bodies",
    },
    .{
        .exe_name = "netz-http-download",
        .path = "examples/http/download.zig",
        .run_step = "run-http-download",
        .description = "Stream a chunked response body into a file",
    },
    .{
        .exe_name = "netz-http-upload-multipart",
        .path = "examples/http/upload_multipart.zig",
        .run_step = "run-http-upload-multipart",
        .description = "Stream a multipart form upload and parse it on the server",
    },
    .{
        .exe_name = "netz-http-cookie-session",
        .path = "examples/http/cookie_session.zig",
        .run_step = "run-http-cookie-session",
        .description = "Persist server cookies across pooled requests",
    },
    .{
        .exe_name = "netz-http-redirects",
        .path = "examples/http/redirects.zig",
        .run_step = "run-http-redirects",
        .description = "Follow relative redirects and report the final URI",
    },
    .{
        .exe_name = "netz-http-https-client",
        .path = "examples/http/https_client.zig",
        .run_step = "run-http-https-client",
        .description = "HTTPS with an explicit pinned server verifier",
    },
    .{
        .exe_name = "netz-http-custom-resolver",
        .path = "examples/http/custom_resolver.zig",
        .run_step = "run-http-custom-resolver",
        .description = "Map a hostname to a local origin with a custom resolver",
    },
    .{
        .exe_name = "netz-http-proxy-client",
        .path = "examples/http/proxy_client.zig",
        .run_step = "run-http-proxy-client",
        .description = "HTTPS through a local HTTP/1.1 CONNECT proxy",
    },
    .{
        .exe_name = "netz-http-h2-tls",
        .path = "examples/http/h2_tls.zig",
        .run_step = "run-http-h2-tls",
        .description = "HTTP/2 over TLS with the unified client",
    },
    .{
        .exe_name = "netz-http2-mutual-tls",
        .path = "examples/http/http2_mutual_tls.zig",
        .run_step = "run-http2-mutual-tls",
        .description = "Require and present a client certificate over HTTP/2 TLS",
    },
    .{
        .exe_name = "netz-http-alpn-server",
        .path = "examples/http/alpn_server.zig",
        .run_step = "run-http-alpn-server",
        .description = "Serve HTTP/2 and HTTP/1.1 on one TLS port via ALPN",
    },
    .{
        .exe_name = "netz-http-mutual-tls",
        .path = "examples/http/mutual_tls.zig",
        .run_step = "run-http-mutual-tls",
        .description = "Require and present a client certificate over HTTPS",
    },
    .{
        .exe_name = "netz-http-custom-ca",
        .path = "examples/http/custom_ca.zig",
        .run_step = "run-http-custom-ca",
        .description = "Trust a private CA through an in-memory system store",
    },
    .{
        .exe_name = "netz-http-content-coding",
        .path = "examples/http/content_coding.zig",
        .run_step = "run-http-content-coding",
        .description = "Request and decode a gzip response like curl --compressed",
    },
    .{
        .exe_name = "netz-http-digest",
        .path = "examples/http/digest.zig",
        .run_step = "run-http-digest",
        .description = "Generate and verify RFC 9530 Content-Digest fields",
    },
    .{
        .exe_name = "netz-http-socks5",
        .path = "examples/http/socks5_proxy.zig",
        .run_step = "run-http-socks5",
        .description = "Fetch through a local SOCKS5 proxy with remote DNS",
    },
    .{
        .exe_name = "netz-http-timeouts",
        .path = "examples/http/timeouts.zig",
        .run_step = "run-http-timeouts",
        .description = "Bound a complete request with a timeout or absolute deadline",
    },
    .{
        .exe_name = "netz-http-unix-socket",
        .path = "examples/http/unix_socket.zig",
        .run_step = "run-http-unix-socket",
        .description = "Serve and call HTTP/1.1 over a Unix domain socket",
    },
    .{
        .exe_name = "netz-http-h3-prefer",
        .path = "examples/http/h3_prefer.zig",
        .run_step = "run-http-h3-prefer",
        .description = "prefer_http3 selection against a local QUIC/TLS origin",
    },
    .{
        .exe_name = "netz-http-pool-alt-svc-h3",
        .path = "examples/http/pool_alt_svc_h3.zig",
        .run_step = "run-http-pool-alt-svc-h3",
        .description = "Upgrade a pooled origin from H2 to Alt-Svc HTTP/3",
    },
    .{
        .exe_name = "netz-http-server-routes",
        .path = "examples/http/server_routes.zig",
        .run_step = "run-http-server-routes",
        .description = "Route several HTTP/1.1 paths with a graceful shutdown route",
    },
    .{
        .exe_name = "netz-http-server-serve-until",
        .path = "examples/http/server_serve_until.zig",
        .run_step = "run-http-server-serve-until",
        .description = "Run the managed HTTP/1.1 serve loop with graceful shutdown",
    },
    .{
        .exe_name = "netz-http-upload-reader",
        .path = "examples/http/upload_reader.zig",
        .run_step = "run-http-upload-reader",
        .description = "Stream a request body from a Reader",
    },

    // QUIC examples
    .{
        .exe_name = "netz-quic-echo",
        .path = "examples/quic/quic_echo.zig",
        .run_step = "run-quic-echo",
        .description = "Run a local preconfigured-key QUIC echo smoke test",
    },
    .{
        .exe_name = "netz-quic-handshake-echo",
        .path = "examples/quic/quic_handshake_echo.zig",
        .run_step = "run-quic-handshake-echo",
        .description = "Run a local real-handshake QUIC STREAM echo smoke test",
    },
    .{
        .exe_name = "netz-quic-retry",
        .path = "examples/quic/quic_retry.zig",
        .run_step = "run-quic-retry",
        .description = "Run the QUIC Retry address-validation example",
    },
    .{
        .exe_name = "netz-quic-version-negotiation",
        .path = "examples/quic/quic_version_negotiation.zig",
        .run_step = "run-quic-version-negotiation",
        .description = "Run the QUIC Version Negotiation v1-to-v2 example",
    },
    .{
        .exe_name = "netz-quic-version-negotiation-failed",
        .path = "examples/quic/quic_version_negotiation_failed.zig",
        .run_step = "run-quic-version-negotiation-failed",
        .description = "Reject a Version Negotiation with no common version",
    },
    .{
        .exe_name = "netz-quic-datagram-echo",
        .path = "examples/quic/quic_datagram_echo.zig",
        .run_step = "run-quic-datagram-echo",
        .description = "Run a local QUIC DATAGRAM echo smoke test",
    },
    .{
        .exe_name = "netz-quic-close",
        .path = "examples/quic/quic_close.zig",
        .run_step = "run-quic-close",
        .description = "Run a local QUIC application-close smoke test",
    },
    .{
        .exe_name = "netz-quic-0rtt",
        .path = "examples/quic/quic_0rtt.zig",
        .run_step = "run-quic-0rtt",
        .description = "Run a local QUIC 0-RTT ticket resumption example",
    },
    .{
        .exe_name = "netz-quic-0rtt-rejected",
        .path = "examples/quic/quic_0rtt_rejected.zig",
        .run_step = "run-quic-0rtt-rejected",
        .description = "Reject QUIC 0-RTT and replay the frame over 1-RTT",
    },
    .{
        .exe_name = "netz-quic-key-update",
        .path = "examples/quic/quic_key_update.zig",
        .run_step = "run-quic-key-update",
        .description = "Run a local QUIC 1-RTT key update example",
    },
    .{
        .exe_name = "netz-quic-batch-send",
        .path = "examples/quic/quic_batch_send.zig",
        .run_step = "run-quic-batch-send",
        .description = "Run a local QUIC sendMany batch submission example",
    },
    .{
        .exe_name = "netz-quic-multipath",
        .path = "examples/quic/quic_multipath.zig",
        .run_step = "run-quic-multipath",
        .description = "Run a local RFC 10069 two-path QUIC STREAM smoke test",
    },

    // WebSocket examples
    .{
        .exe_name = "netz-websocket-echo",
        .path = "examples/websocket/websocket_echo.zig",
        .run_step = "run-websocket-echo",
        .description = "Run the WebSocket local echo example",
    },
    .{
        .exe_name = "netz-websocket-auth",
        .path = "examples/websocket/websocket_auth.zig",
        .run_step = "run-websocket-auth",
        .description = "Reject an unauthenticated Upgrade and accept a Bearer token",
    },
    .{
        .exe_name = "netz-websocket-origin",
        .path = "examples/websocket/websocket_origin.zig",
        .run_step = "run-websocket-origin",
        .description = "Reject a cross-origin Upgrade and accept an allowlisted Origin",
    },
    .{
        .exe_name = "netz-websocket-compression",
        .path = "examples/websocket/websocket_compression.zig",
        .run_step = "run-websocket-compression",
        .description = "Run the WebSocket RFC 7692 permessage-deflate example",
    },
    .{
        .exe_name = "netz-websocket-stream-adapter",
        .path = "examples/websocket/websocket_stream_adapter.zig",
        .run_step = "run-websocket-stream-adapter",
        .description = "Run WebSocket framing over a caller-supplied byte stream",
    },
    .{
        .exe_name = "netz-websocket-h3-compression",
        .path = "examples/websocket/websocket_h3_compression.zig",
        .run_step = "run-websocket-h3-compression",
        .description = "Run RFC 7692 compression over RFC 9220 WebSocket",
    },
    .{
        .exe_name = "netz-websocket-h2-compression",
        .path = "examples/websocket/websocket_h2_compression.zig",
        .run_step = "run-websocket-h2-compression",
        .description = "Run RFC 7692 compression over RFC 8441 WebSocket",
    },
    .{
        .exe_name = "netz-websocket-wss-echo",
        .path = "examples/websocket/wss_echo.zig",
        .run_step = "run-websocket-wss-echo",
        .description = "Run the WSS echo example with a pinned server key",
    },
    .{
        .exe_name = "netz-websocket-mutual-tls",
        .path = "examples/websocket/wss_mutual_tls.zig",
        .run_step = "run-websocket-mutual-tls",
        .description = "Require a client certificate on a WSS Upgrade",
    },
    .{
        .exe_name = "netz-websocket-h2-mutual-tls",
        .path = "examples/websocket/websocket_h2_mutual_tls.zig",
        .run_step = "run-websocket-h2-mutual-tls",
        .description = "Require a client certificate on RFC 8441 over TLS",
    },
    .{
        .exe_name = "netz-websocket-h3-mutual-tls",
        .path = "examples/websocket/websocket_h3_mutual_tls.zig",
        .run_step = "run-websocket-h3-mutual-tls",
        .description = "Require a client certificate on RFC 9220",
    },
    .{
        .exe_name = "netz-websocket-h2-echo",
        .path = "examples/websocket/websocket_h2_echo.zig",
        .run_step = "run-websocket-h2-echo",
        .description = "Run the RFC 8441 WebSocket-over-HTTP/2 echo example",
    },
    .{
        .exe_name = "netz-websocket-h2-tls-echo",
        .path = "examples/websocket/websocket_h2_tls_echo.zig",
        .run_step = "run-websocket-h2-tls-echo",
        .description = "Run the RFC 8441 WebSocket-over-HTTP/2 TLS echo example",
    },
    .{
        .exe_name = "netz-websocket-close",
        .path = "examples/websocket/close_handshake.zig",
        .run_step = "run-websocket-close",
        .description = "Run the WebSocket close handshake metadata example",
    },
    .{
        .exe_name = "netz-websocket-h3-close-drain",
        .path = "examples/websocket/h3_close_drain.zig",
        .run_step = "run-websocket-h3-close-drain",
        .description = "Drain an in-flight frame while closing a WebSocket over HTTP/3",
    },
    .{
        .exe_name = "netz-websocket-h2-close-auto",
        .path = "examples/websocket/h2_close_auto.zig",
        .run_step = "run-websocket-h2-close-auto",
        .description = "Run the HTTP/2 WebSocket automatic close-reply example",
    },
    .{
        .exe_name = "netz-websocket-h3-echo",
        .path = "examples/websocket/websocket_h3_echo.zig",
        .run_step = "run-websocket-h3-echo",
        .description = "Run the RFC 9220 WebSocket-over-HTTP/3 echo example",
    },
    .{
        .exe_name = "netz-websocket-connect-rejected",
        .path = "examples/websocket/connect_rejected.zig",
        .run_step = "run-websocket-connect-rejected",
        .description = "Reject a WebSocket Upgrade and inspect the response",
    },
    .{
        .exe_name = "netz-websocket-h2-connect-rejected",
        .path = "examples/websocket/h2_connect_rejected.zig",
        .run_step = "run-websocket-h2-connect-rejected",
        .description = "Reject an RFC 8441 CONNECT and reuse the parent connection",
    },
    .{
        .exe_name = "netz-websocket-h3-connect-rejected",
        .path = "examples/websocket/h3_connect_rejected.zig",
        .run_step = "run-websocket-h3-connect-rejected",
        .description = "Reject an RFC 9220 CONNECT and inspect the response",
    },

    // WebTransport examples
    .{
        .exe_name = "netz-webtransport-datagram-echo",
        .path = "examples/webtransport/datagram_echo.zig",
        .run_step = "run-webtransport-datagram-echo",
        .description = "Run the WebTransport DATAGRAM echo example",
    },
    .{
        .exe_name = "netz-webtransport-h2-capsule-echo",
        .path = "examples/webtransport/h2_capsule_echo.zig",
        .run_step = "run-webtransport-h2-capsule-echo",
        .description = "Echo one virtual stream over HTTP/2 WebTransport capsules",
    },
    .{
        .exe_name = "netz-webtransport-handshake-stream",
        .path = "examples/webtransport/webtransport_handshake_stream.zig",
        .run_step = "run-webtransport-handshake-stream",
        .description = "Run real-handshake WebTransport bidi/uni stream echo",
    },
    .{
        .exe_name = "netz-webtransport-endpoint-sessions",
        .path = "examples/webtransport/endpoint_sessions.zig",
        .run_step = "run-webtransport-endpoint-sessions",
        .description = "Run two WebTransport sessions on one QUIC connection",
    },
    .{
        .exe_name = "netz-webtransport-endpoint-rejected",
        .path = "examples/webtransport/endpoint_rejected.zig",
        .run_step = "run-webtransport-endpoint-rejected",
        .description = "Reject one H3 endpoint session and accept the next",
    },
    .{
        .exe_name = "netz-webtransport-endpoint-serve",
        .path = "examples/webtransport/endpoint_serve.zig",
        .run_step = "run-webtransport-endpoint-serve",
        .description = "Run the callback-driven WebTransport serveUntil loop",
    },
    .{
        .exe_name = "netz-webtransport-h2-endpoint",
        .path = "examples/webtransport/h2_endpoint_sessions.zig",
        .run_step = "run-webtransport-h2-endpoint",
        .description = "Run WebTransport over HTTP/2 through the endpoint layer",
    },
    .{
        .exe_name = "netz-webtransport-h2-reconnecting",
        .path = "examples/webtransport/h2_reconnecting.zig",
        .run_step = "run-webtransport-h2-reconnecting",
        .description = "Run WebTransport over HTTP/2 across a reconnected transport",
    },
    .{
        .exe_name = "netz-webtransport-application-protocol",
        .path = "examples/webtransport/application_protocol.zig",
        .run_step = "run-webtransport-application-protocol",
        .description = "Negotiate a WebTransport application protocol over HTTP/3",
    },
    .{
        .exe_name = "netz-webtransport-mutual-tls",
        .path = "examples/webtransport/mutual_tls.zig",
        .run_step = "run-webtransport-mutual-tls",
        .description = "Require a client certificate on a WebTransport session",
    },
    .{
        .exe_name = "netz-webtransport-h2-mutual-tls",
        .path = "examples/webtransport/h2_mutual_tls.zig",
        .run_step = "run-webtransport-h2-mutual-tls",
        .description = "Require a client certificate on an HTTP/2 WebTransport session",
    },
    .{
        .exe_name = "netz-webtransport-connect-rejected",
        .path = "examples/webtransport/connect_rejected.zig",
        .run_step = "run-webtransport-connect-rejected",
        .description = "Inspect a rejected WebTransport Extended CONNECT response",
    },
    .{
        .exe_name = "netz-webtransport-h2-connect-rejected",
        .path = "examples/webtransport/h2_connect_rejected.zig",
        .run_step = "run-webtransport-h2-connect-rejected",
        .description = "Inspect a rejected HTTP/2 WebTransport CONNECT response",
    },
    .{
        .exe_name = "netz-webtransport-key-update",
        .path = "examples/webtransport/key_update.zig",
        .run_step = "run-webtransport-key-update",
        .description = "Initiate a WebTransport HTTP/3 TLS key update",
    },
    .{
        .exe_name = "netz-webtransport-h2-key-update",
        .path = "examples/webtransport/h2_key_update.zig",
        .run_step = "run-webtransport-h2-key-update",
        .description = "Initiate a connection-wide WebTransport HTTP/2 key update",
    },

    // MQTT examples
    .{
        .exe_name = "netz-mqtt-broker",
        .path = "examples/mqtt/mqtt_broker.zig",
        .run_step = "run-mqtt-broker",
        .description = "Run the bounded MQTT 5 TCP broker",
    },

    // Logging example
    .{
        .exe_name = "netz-logging",
        .path = "examples/logging.zig",
        .run_step = "run-logging",
        .description = "Run the process-wide kron logging example",
    },

    // Benchmarks: HTTP/1.1
    .{
        .exe_name = "netz-bench-http1-parse",
        .path = "examples/benchmarks/bench_http1_parse.zig",
        .run_step = "bench-http1-parse",
        .description = "Benchmark HTTP/1 borrowed head parsing against owned parsing",
    },
    .{
        .exe_name = "netz-bench-http1-pipeline",
        .path = "examples/benchmarks/bench_http1_pipeline.zig",
        .run_step = "bench-http1-pipeline",
        .description = "Benchmark HTTP/1 persistent 16-request pipelines",
    },
    .{
        .exe_name = "netz-bench-http1-body",
        .path = "examples/benchmarks/bench_http1_body.zig",
        .run_step = "bench-http1-body",
        .description = "Benchmark HTTP/1 fixed or chunked streaming bodies",
    },

    // Benchmarks: HTTP content coding
    .{
        .exe_name = "netz-bench-http-content-coding",
        .path = "examples/benchmarks/bench_http_content_coding.zig",
        .run_step = "bench-http-content-coding",
        .description = "Benchmark bounded HTTP Content-Encoding decode",
    },

    // Benchmarks: HTTP/2
    .{
        .exe_name = "netz-bench-http2-hpack",
        .path = "examples/benchmarks/bench_http2_hpack.zig",
        .run_step = "bench-http2-hpack",
        .description = "Benchmark HTTP/2 HPACK stateful compression against stateless helpers",
    },
    .{
        .exe_name = "netz-bench-http2-h2c",
        .path = "examples/benchmarks/bench_http2_h2c.zig",
        .run_step = "bench-http2-h2c",
        .description = "Benchmark HTTP/2 h2c persistent request/response round trips",
    },
    .{
        .exe_name = "netz-bench-http2-body",
        .path = "examples/benchmarks/bench_http2_body.zig",
        .run_step = "bench-http2-body",
        .description = "Benchmark HTTP/2 h2c fixed-body round trips",
    },
    .{
        .exe_name = "netz-bench-http2-flow",
        .path = "examples/benchmarks/bench_http2_flow.zig",
        .run_step = "bench-http2-flow",
        .description = "Benchmark flow-controlled parallel HTTP/2 responses",
    },

    // Benchmarks: HTTP/3 and CONNECT-UDP capsules
    .{
        .exe_name = "netz-bench-http3-dev",
        .path = "examples/benchmarks/bench_http3_dev.zig",
        .run_step = "bench-http3-dev",
        .description = "Benchmark HTTP/3 cleartext development request/response round trips",
    },
    .{
        .exe_name = "netz-bench-http3-handshake-transfer",
        .path = "examples/benchmarks/bench_http3_handshake_transfer.zig",
        .run_step = "bench-http3-handshake-transfer",
        .description = "Benchmark HTTP/3 real-handshake paced transfer throughput",
    },
    .{
        .exe_name = "netz-bench-http3-capsule",
        .path = "examples/benchmarks/bench_http3_capsule.zig",
        .run_step = "bench-http3-capsule",
        .description = "Benchmark HTTP/3 Capsule Protocol parsing and caller-buffer encoding",
    },
    .{
        .exe_name = "netz-bench-connect-udp-capsule",
        .path = "examples/benchmarks/bench_connect_udp_capsule.zig",
        .run_step = "bench-connect-udp-capsule",
        .description = "Benchmark CONNECT-UDP Capsule Session send and receive paths",
    },
    .{
        .exe_name = "netz-bench-http3-qpack",
        .path = "examples/benchmarks/bench_http3_qpack.zig",
        .run_step = "bench-http3-qpack",
        .description = "Benchmark HTTP/3 QPACK dynamic field-section encoding",
    },

    // Benchmarks: gRPC
    .{
        .exe_name = "netz-bench-grpc-shared",
        .path = "examples/benchmarks/bench_grpc_shared.zig",
        .run_step = "bench-grpc-shared",
        .description = "Benchmark shared gRPC persistent ping-pong and RPC creation",
    },
    .{
        .exe_name = "netz-bench-grpc-unary",
        .path = "examples/benchmarks/bench_grpc_unary.zig",
        .run_step = "bench-grpc-unary",
        .description = "Benchmark ordinary gRPC unary persistent round trips",
    },

    // Benchmarks: QUIC
    .{
        .exe_name = "netz-bench-quic-datagram",
        .path = "examples/benchmarks/bench_quic_datagram.zig",
        .run_step = "bench-quic-datagram",
        .description = "Benchmark raw QUIC DATAGRAM throughput",
    },
    .{
        .exe_name = "netz-bench-quic-handshake-stream",
        .path = "examples/benchmarks/bench_quic_handshake_stream.zig",
        .run_step = "bench-quic-handshake-stream",
        .description = "Benchmark real-handshake raw QUIC STREAM throughput",
    },
    .{
        .exe_name = "netz-bench-quic-stream-ids",
        .path = "examples/benchmarks/bench_quic_stream_ids.zig",
        .run_step = "bench-quic-stream-ids",
        .description = "Benchmark active QUIC receive-stream ID enumeration",
    },
    .{
        .exe_name = "netz-bench-quic-endpoint-cid-sync",
        .path = "examples/benchmarks/bench_quic_endpoint_cid_sync.zig",
        .run_step = "bench-quic-endpoint-cid-sync",
        .description = "Benchmark shared-endpoint CID route synchronization",
    },
    .{
        .exe_name = "netz-bench-quic-connection-router",
        .path = "examples/benchmarks/bench_quic_connection_router.zig",
        .run_step = "bench-quic-connection-router",
        .description = "Benchmark shared-endpoint CID routing",
    },
    .{
        .exe_name = "netz-bench-quic-endpoint-timers",
        .path = "examples/benchmarks/bench_quic_endpoint_timers.zig",
        .run_step = "bench-quic-endpoint-timers",
        .description = "Benchmark shared-endpoint timer scheduler scaling",
    },
    .{
        .exe_name = "netz-bench-quic-endpoint-pending",
        .path = "examples/benchmarks/bench_quic_endpoint_pending.zig",
        .run_step = "bench-quic-endpoint-pending",
        .description = "Benchmark shared-endpoint pending packet lookup scaling",
    },
    .{
        .exe_name = "netz-bench-quic-short-packet",
        .path = "examples/benchmarks/bench_quic_short_packet.zig",
        .run_step = "bench-quic-short-packet",
        .description = "Benchmark QUIC short packet in-place sealing against allocating sealing",
    },
    .{
        .exe_name = "netz-bench-quic-padding-parse",
        .path = "examples/benchmarks/bench_quic_padding_parse.zig",
        .run_step = "bench-quic-padding-parse",
        .description = "Benchmark long QUIC PADDING frame parsing",
    },
    .{
        .exe_name = "netz-bench-quic-lb",
        .path = "examples/benchmarks/bench_quic_lb.zig",
        .run_step = "bench-quic-lb",
        .description = "Benchmark draft-21 QUIC-LB encrypted server routing",
    },
    .{
        .exe_name = "netz-bench-quic-udp-batch",
        .path = "examples/benchmarks/bench_quic_udp_batch.zig",
        .run_step = "bench-quic-udp-batch",
        .description = "Benchmark QUIC UDP_SEGMENT batches against sendmmsg",
    },
    .{
        .exe_name = "netz-bench-quic-one-rtt-send",
        .path = "examples/benchmarks/bench_quic_one_rtt_send.zig",
        .run_step = "bench-quic-one-rtt-send",
        .description = "Benchmark QUIC 1-RTT batched protection and send",
    },
    .{
        .exe_name = "netz-bench-quic-one-rtt-receive",
        .path = "examples/benchmarks/bench_quic_one_rtt_receive.zig",
        .run_step = "bench-quic-one-rtt-receive",
        .description = "Benchmark QUIC 1-RTT UDP_GRO batch receive",
    },
    .{
        .exe_name = "netz-bench-quic-ack-ranges",
        .path = "examples/benchmarks/bench_quic_ack_ranges.zig",
        .run_step = "bench-quic-ack-ranges",
        .description = "Benchmark QUIC ACK range generation with caller storage",
    },
    .{
        .exe_name = "netz-bench-quic-stream-window",
        .path = "examples/benchmarks/bench_quic_stream_window.zig",
        .run_step = "bench-quic-stream-window",
        .description = "Benchmark bounded QUIC receive stream compaction",
    },
    .{
        .exe_name = "netz-bench-quic-ticket-keyring",
        .path = "examples/benchmarks/bench_quic_ticket_keyring.zig",
        .run_step = "bench-quic-ticket-keyring",
        .description = "Benchmark stateless QUIC session ticket seal/open",
    },

    // Benchmarks: WebSocket
    .{
        .exe_name = "netz-bench-websocket-frame",
        .path = "examples/benchmarks/bench_websocket_frame.zig",
        .run_step = "bench-websocket-frame",
        .description = "Benchmark WebSocket caller-buffer and streaming frame encoding",
    },
    .{
        .exe_name = "netz-bench-websocket-receive-buffer",
        .path = "src/websocket/runtime/message/bench_buffer.zig",
        .run_step = "bench-websocket-receive-buffer",
        .description = "Benchmark eager versus amortized WebSocket receive-buffer consumption",
    },
    .{
        .exe_name = "netz-bench-websocket-echo",
        .path = "examples/benchmarks/bench_websocket_echo.zig",
        .run_step = "bench-websocket-echo",
        .description = "Benchmark persistent WebSocket 4 KiB binary echo",
    },
    .{
        .exe_name = "netz-bench-websocket-h2-echo",
        .path = "examples/benchmarks/bench_websocket_h2_echo.zig",
        .run_step = "bench-websocket-h2-echo",
        .description = "Benchmark RFC 8441 WebSocket 4 KiB binary echo",
    },
    .{
        .exe_name = "netz-bench-websocket-h3-echo",
        .path = "examples/benchmarks/bench_websocket_h3_echo.zig",
        .run_step = "bench-websocket-h3-echo",
        .description = "Benchmark RFC 9220 WebSocket 4 KiB binary echo",
    },

    // Benchmarks: WebTransport
    .{
        .exe_name = "netz-bench-webtransport-datagram",
        .path = "examples/benchmarks/bench_webtransport_datagram.zig",
        .run_step = "bench-webtransport-datagram",
        .description = "Benchmark WebTransport datagram round trips over HTTP/3",
    },
    .{
        .exe_name = "netz-bench-webtransport-stream",
        .path = "examples/benchmarks/bench_webtransport_stream.zig",
        .run_step = "bench-webtransport-stream",
        .description = "Benchmark incremental WebTransport stream transfer",
    },
    .{
        .exe_name = "netz-bench-webtransport-stream-batch",
        .path = "examples/benchmarks/bench_webtransport_stream_batch.zig",
        .run_step = "bench-webtransport-stream-batch",
        .description = "Benchmark WebTransport steady stream-batch staging",
    },

    // Benchmarks: MQTT
    .{
        .exe_name = "netz-bench-mqtt-router",
        .path = "examples/benchmarks/bench_mqtt_router.zig",
        .run_step = "bench-mqtt-router",
        .description = "Benchmark MQTT router trie matching against a linear scan",
    },
    .{
        .exe_name = "netz-bench-mqtt-router-match",
        .path = "examples/benchmarks/bench_mqtt_router_match.zig",
        .run_step = "bench-mqtt-router-match",
        .description = "Sample MQTT router match and shared-selection latency with harnessz",
    },
    .{
        .exe_name = "netz-bench-mqtt-broker",
        .path = "examples/benchmarks/bench_mqtt_broker.zig",
        .run_step = "bench-mqtt-broker",
        .description = "Run the external MQTT 5 TCP broker fanout workload",
    },
    .{
        .exe_name = "netz-bench-mqtt-websocket",
        .path = "examples/benchmarks/bench_mqtt_websocket.zig",
        .run_step = "bench-mqtt-websocket",
        .description = "Benchmark MQTT-over-WebSocket QoS 1 publish/PUBACK round trips",
    },
    .{
        .exe_name = "netz-bench-mqtt-tls",
        .path = "examples/benchmarks/bench_mqtt_tls.zig",
        .run_step = "bench-mqtt-tls",
        .description = "Benchmark MQTT-over-TLS QoS 1 publish/PUBACK round trips",
    },
    .{
        .exe_name = "netz-bench-mqtt-retained",
        .path = "examples/benchmarks/bench_mqtt_retained.zig",
        .run_step = "bench-mqtt-retained",
        .description = "Benchmark MQTT retained-message exact and wildcard lookup",
    },
    .{
        .exe_name = "netz-bench-mqtt-acl",
        .path = "examples/benchmarks/bench_mqtt_acl.zig",
        .run_step = "bench-mqtt-acl",
        .description = "Benchmark MQTT ACL-file authorization across many rules",
    },
    .{
        .exe_name = "netz-bench-mqtt-shared-properties",
        .path = "examples/benchmarks/bench_mqtt_shared_properties.zig",
        .run_step = "bench-mqtt-shared-properties",
        .description = "Benchmark shared MQTT Session metadata allocations and logical ownership",
    },
    .{
        .exe_name = "netz-bench-mqtt-commit-log",
        .path = "examples/benchmarks/bench_mqtt_commit_log.zig",
        .run_step = "bench-mqtt-commit-log",
        .description = "Measure MQTT snapshot serialization, journal append and fsync costs",
    },
    .{
        .exe_name = "netz-bench-mqtt-session",
        .path = "examples/benchmarks/bench_mqtt_session.zig",
        .run_step = "bench-mqtt-session",
        .description = "Benchmark MQTT persistent-session resume, queue and drain",
    },
    .{
        .exe_name = "netz-bench-mqtt-deadline",
        .path = "examples/benchmarks/bench_mqtt_deadline.zig",
        .run_step = "bench-mqtt-deadline",
        .description = "Benchmark complete QoS 1/2 delivery through deadline Session replay",
    },
    .{
        .exe_name = "netz-bench-mqtt-will",
        .path = "examples/benchmarks/bench_mqtt_will.zig",
        .run_step = "bench-mqtt-will",
        .description = "Benchmark MQTT Will Delay scheduling and polling",
    },

    // Benchmarks: I/O and deadlines
    .{
        .exe_name = "netz-bench-io-deadline",
        .path = "examples/benchmarks/bench_io_deadline.zig",
        .run_step = "bench-io-deadline",
        .description = "Benchmark zio-backed timed I/O deadline overhead",
    },
};
