//! HTTP/3 425 Too Early and automatic 1-RTT replay.
//!
//! The first H3 connection obtains a ticket and caches it. The second
//! connection offers a safe GET in 0-RTT; TLS accepts the early data, but the
//! handler answers 425 because the request was early. `requestWithEarlyData`
//! replays it once over 1-RTT and reports `retry_reason = .too_early`.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );
    const certificate_chain = [_][]const u8{&certificate_der};

    var client_cache = try netz.quic.resumption.Cache.init(allocator, 4);
    defer client_cache.deinit();
    var server_store = try netz.quic.resumption.ticket.ServerStore.init(
        allocator,
        io,
        4,
    );
    defer server_store.deinit();
    var replay_filter = try netz.quic.zero_rtt.ReplayFilter.init(
        allocator,
        io,
        8,
    );
    defer replay_filter.deinit();

    const server_cid = [_]u8{ 0x90, 0x91, 0x92, 0x93 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .identity = .{
                    .certificate_chain = &certificate_chain,
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0x94} ** 32,
                .x25519_secret_key = [_]u8{0x95} ** 32,
                .max_crypto_buffer = 64 * 1024,
                .auto_resumption = .{
                    .allocator = allocator,
                    .store = &server_store,
                    .now_ms = 1_000,
                },
                .early_data = .{
                    .accept = true,
                    .replay_filter = &replay_filter,
                    .replay_key = "h3-0rtt-example",
                },
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer server.deinit();

    const FirstServer = struct {
        server: *netz.http3.runtime.HandshakeServer,
        store: *netz.quic.resumption.ticket.ServerStore,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var session = try shared.server.accept();
            defer session.deinit();
            var request = try session.receiveRequest();
            defer request.deinit(
                session.established.connection.endpoint.allocator,
            );
            // Issue the ticket before the response so the client's response
            // pump observes it first and caches it opportunistically.
            _ = try session.established.issueSessionTicket(
                session.established.connection.endpoint.io,
                .{
                    .store = shared.store,
                    .now_ms = 1_000,
                    .lifetime_seconds = 3_600,
                    .allow_early_data = true,
                    .nonce = [_]u8{0xb6} ** 16,
                    .identity = [_]u8{0xb7} ** 32,
                    .age_add = 41,
                },
            );
            try session.sendResponse(request.stream_id, .{
                .status = 200,
                .body = "first",
            });
        }
    };

    var first_server = FirstServer{
        .server = &server,
        .store = &server_store,
    };
    var first_server_task = io.async(FirstServer.run, .{&first_server});
    defer first_server_task.cancel(io);

    const original_dcid = [_]u8{ 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d };
    const client_cid = [_]u8{ 0x9e, 0x9f, 0xa0, 0xa1 };
    const client_options = netz.http3.runtime.HandshakeClientOptions{
        .handshake = .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0xa2} ** 32,
            .x25519_secret_key = [_]u8{0xa3} ** 32,
            .max_crypto_buffer = 64 * 1024,
            .auto_resumption = .{
                .cache = &client_cache,
                .server_id = "localhost:443",
                .now_ms = 1_000,
            },
        },
        .session = .{
            .max_stream_buffer = 64 * 1024,
            .max_stream_frame_data = 512,
        },
    };
    var first_client = try netz.http3.runtime.HandshakeClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
        client_options,
    );
    defer first_client.deinit();

    const first_stream = try first_client.sendRequest(.{
        .method = "GET",
        .path = "/first",
        .authority = "localhost",
    });
    var first_response = try first_client.receiveResponse(first_stream);
    defer first_response.deinit(allocator);
    if (!std.mem.eql(u8, first_response.response.body, "first")) {
        return error.UnexpectedBody;
    }
    // The client options carry `auto_resumption`, so the response pump feeds
    // post-handshake CRYPTO into the ticket receiver and the cache fills
    // without any extra socket read.
    first_server_task.await(io);
    if (first_server.err) |err| return err;
    if (client_cache.count() != 1) return error.MissingSessionTicket;
    const remembered_settings = first_client.peerSettings() orelse
        return error.MissingPeerSettings;

    var lease = (try client_cache.beginEarlyData(
        "localhost:443",
        "h3",
        1_500,
    )) orelse return error.MissingEarlyDataLease;
    defer lease.deinit();

    const SecondServer = struct {
        server: *netz.http3.runtime.HandshakeServer,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var session = try shared.server.accept();
            defer session.deinit();
            if (session.established.early_data_status != .accepted) {
                return error.EarlyDataNotAccepted;
            }
            for (0..2) |_| {
                var request = try session.receiveRequest();
                defer request.deinit(
                    session.established.connection.endpoint.allocator,
                );
                if (request.was_early_data) {
                    try session.sendResponse(request.stream_id, .{
                        .status = 425,
                    });
                } else {
                    try session.sendResponse(request.stream_id, .{
                        .status = 200,
                        .body = "replayed",
                    });
                }
            }
        }
    };

    var second_server = SecondServer{ .server = &server };
    var second_server_task = io.async(SecondServer.run, .{&second_server});
    defer second_server_task.cancel(io);

    var early_options = client_options;
    early_options.handshake.auto_resumption = null;
    // The lease already names the origin; only the ticket-age clock input is
    // still required for the QUIC resumption validation.
    early_options.handshake.resumption_now_ms = 1_500;
    early_options.handshake.random = [_]u8{0xa4} ** 32;
    early_options.handshake.x25519_secret_key = [_]u8{0xa5} ** 32;
    early_options.handshake.original_destination_connection_id = &[_]u8{
        0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
    };
    early_options.handshake.local_connection_id = &[_]u8{ 0xae, 0xaf, 0xb0, 0xb1 };

    var result = try netz.http3.runtime.HandshakeClient.requestWithEarlyData(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{
            .method = "GET",
            .path = "/early",
            .authority = "localhost",
        },
        .{},
        remembered_settings,
        .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
        early_options,
        &client_cache,
        &lease,
    );
    defer result.deinit(allocator);
    second_server_task.await(io);
    if (second_server.err) |err| return err;

    if (result.disposition != .accepted) return error.EarlyDataNotAccepted;
    if (result.retry_reason != .too_early) {
        return error.UnexpectedRetryReason;
    }
    if (!std.mem.eql(u8, result.response.response.body, "replayed")) {
        return error.UnexpectedBody;
    }
    std.debug.print(
        "HTTP/3 425 Too Early replayed: disposition={t} retry={t} body={s}\n",
        .{
            result.disposition,
            result.retry_reason,
            result.response.response.body,
        },
    );
}
