//! QUIC 0-RTT rejection with an explicit 1-RTT replay.
//!
//! The first handshake issues a session ticket with early data allowed; the
//! client caches it. The second handshake offers one 0-RTT PING, but the
//! server policy sets `early_data.accept = false`. Both peers report
//! `.rejected`, and the client replays the PING over 1-RTT where the server
//! receives it.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server_endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 4096 },
    );
    defer server_endpoint.deinit();
    var client_endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 4096 },
    );
    defer client_endpoint.deinit();

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );
    const certificate_chain = [_][]const u8{&certificate_der};
    const server_identity = netz.quic.handshake.ServerOptions{
        .local_connection_id = "server",
        .random = [_]u8{0xb1} ** 32,
        .x25519_secret_key = [_]u8{0xb2} ** 32,
        .max_crypto_buffer = 64 * 1024,
        .identity = .{
            .certificate_chain = &certificate_chain,
            .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
        },
    };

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

    // First handshake: issue a ticket with early data allowed.
    const FirstServer = struct {
        endpoint: *netz.quic.runtime.Endpoint,
        store: *netz.quic.resumption.ticket.ServerStore,
        options: netz.quic.handshake.ServerOptions,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var established = try netz.quic.handshake.accept(
                shared.endpoint,
                shared.options,
            );
            defer established.deinit();
            _ = try established.issueSessionTicket(
                shared.endpoint.io,
                .{
                    .store = shared.store,
                    .now_ms = 1_000,
                    .lifetime_seconds = 3_600,
                    .allow_early_data = true,
                    .nonce = [_]u8{0x11} ** 16,
                    .identity = [_]u8{0x22} ** 32,
                    .age_add = 17,
                },
            );
        }
    };

    var first_server = FirstServer{
        .endpoint = &server_endpoint,
        .store = &server_store,
        .options = server_identity,
    };
    var first_server_task = io.async(FirstServer.run, .{&first_server});
    defer first_server_task.cancel(io);

    var first_client = try netz.quic.handshake.connect(
        &client_endpoint,
        server_endpoint.address(),
        .{
            .original_destination_connection_id = "first001",
            .local_connection_id = "client",
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0xb3} ** 32,
            .x25519_secret_key = [_]u8{0xb4} ** 32,
            .max_crypto_buffer = 64 * 1024,
        },
    );
    defer first_client.deinit();
    try first_client.receiveAndCacheSessionTicket(.{
        .cache = &client_cache,
        .server_id = "localhost:443",
        .now_ms = 1_000,
    });
    first_server_task.await(io);
    if (first_server.err) |err| return err;
    if (client_cache.count() != 1) return error.MissingSessionTicket;

    var lease = (try client_cache.beginEarlyData(
        "localhost:443",
        "h3",
        1_500,
    )) orelse return error.MissingEarlyDataLease;
    defer lease.deinit();

    // Second handshake: the server rejects the offered 0-RTT data.
    const early_frames = [_]netz.quic.Frame{.{ .ping = {} }};
    const SecondServer = struct {
        endpoint: *netz.quic.runtime.Endpoint,
        store: *netz.quic.resumption.ticket.ServerStore,
        replay_filter: *netz.quic.zero_rtt.ReplayFilter,
        options: netz.quic.handshake.ServerOptions,
        err: ?anyerror = null,
        resumed: bool = false,
        status: netz.quic.zero_rtt.handshake.Status = .not_offered,
        replayed: bool = false,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var options = shared.options;
            options.auto_resumption = .{
                .allocator = shared.endpoint.allocator,
                .store = shared.store,
                .now_ms = 1_500,
            };
            options.early_data = .{
                .accept = false,
                .replay_filter = shared.replay_filter,
                .replay_key = "0rtt-rejected-example",
            };
            var established = try netz.quic.handshake.accept(
                shared.endpoint,
                options,
            );
            defer established.deinit();
            shared.resumed = established.resumed;
            shared.status = established.early_data_status;
            while (!shared.replayed) {
                var packet = try established.connection.receivePacket();
                defer packet.deinit(shared.endpoint.allocator);
                for (packet.frames) |frame| switch (frame) {
                    .ping => shared.replayed = true,
                    else => {},
                };
            }
        }
    };

    var second_server = SecondServer{
        .endpoint = &server_endpoint,
        .store = &server_store,
        .replay_filter = &replay_filter,
        .options = server_identity,
    };
    var second_server_task = io.async(SecondServer.run, .{&second_server});
    defer second_server_task.cancel(io);

    var second_client = try netz.quic.handshake.connect(
        &client_endpoint,
        server_endpoint.address(),
        .{
            .original_destination_connection_id = "second01",
            .local_connection_id = "client",
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0xb5} ** 32,
            .x25519_secret_key = [_]u8{0xb6} ** 32,
            .max_crypto_buffer = 64 * 1024,
            .resumption_now_ms = 1_500,
            .resumption_server_id = "localhost:443",
            .early_data = .{
                .cache = &client_cache,
                .lease = &lease,
                .frames = &early_frames,
            },
        },
    );
    defer second_client.deinit();

    if (!second_client.resumed) return error.NotResumed;
    if (second_client.early_data_status != .rejected) {
        return error.ExpectedRejection;
    }
    // The 0-RTT PING never reached the server; replay it over 1-RTT.
    try second_client.connection.send(&.{.{ .ping = {} }});

    second_server_task.await(io);
    if (second_server.err) |err| return err;
    if (!second_server.resumed or second_server.status != .rejected) {
        return error.UnexpectedServerStatus;
    }
    if (!second_server.replayed) return error.MissingReplay;
    std.debug.print(
        "QUIC 0-RTT rejected ok: client={t} server={t} replayed_over_1rtt={}\n",
        .{
            second_client.early_data_status,
            second_server.status,
            second_server.replayed,
        },
    );
}
