//! QUIC Retry address validation.
//!
//! The server answers the first Initial with a Retry carrying an opaque
//! address-validation token. The client retries with that token, the server
//! validates it against a bounded replay filter, and the handshake completes.
//! Both peers report `retry_processed`; the filter records one token.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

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

    const original_dcid = [_]u8{ 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48 };
    const client_cid = [_]u8{ 0x49, 0x4a, 0x4b, 0x4c };
    const server_cid = [_]u8{ 0x4d, 0x4e, 0x4f, 0x50 };

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );
    const certificate_chain = [_][]const u8{&certificate_der};

    const secret: netz.quic.address_validation_token.Secret =
        [_]u8{0xd1} ** netz.quic.address_validation_token.secret_len;
    var replay_filter = try netz.quic.address_validation_token
        .SharedReplayFilter.init(allocator, io, 8);
    defer replay_filter.deinit();

    const server_options: netz.quic.handshake.ServerOptions = .{
        .local_connection_id = &server_cid,
        .random = [_]u8{0xd3} ** 32,
        .x25519_secret_key = [_]u8{0xd4} ** 32,
        .max_crypto_buffer = 64 * 1024,
        .identity = .{
            .certificate_chain = &certificate_chain,
            .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
        },
        .retry = .{
            .secret = secret,
            .peer_address = "client-path",
            .issued_ns = 1_000,
            .lifetime_ns = 5_000,
            .nonce = [_]u8{0xd2} **
                netz.quic.address_validation_token.nonce_len,
        },
        .address_validation_replay_filter = &replay_filter,
    };

    const Shared = struct {
        endpoint: *netz.quic.runtime.Endpoint,
        options: netz.quic.handshake.ServerOptions,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            shared.runFallible() catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var established = try netz.quic.handshake.accept(
                shared.endpoint,
                shared.options,
            );
            defer established.deinit();
            if (!established.retry_processed) {
                return error.MissingRetry;
            }
            var packet = try established.connection.receivePacket();
            defer packet.deinit(shared.endpoint.allocator);
            std.debug.print(
                "server validated the retry token and received a packet\n",
                .{},
            );
        }
    };
    var shared = Shared{
        .endpoint = &server_endpoint,
        .options = server_options,
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var established = try netz.quic.handshake.connect(
        &client_endpoint,
        server_endpoint.address(),
        .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0xd5} ** 32,
            .x25519_secret_key = [_]u8{0xd6} ** 32,
            .max_crypto_buffer = 64 * 1024,
        },
    );
    defer established.deinit();
    if (!established.retry_processed) return error.MissingRetry;

    try established.connection.send(&.{.{ .ping = {} }});

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "QUIC Retry ok: retry_processed={}, replay_filter_entries={d}\n",
        .{ established.retry_processed, replay_filter.entryCount() },
    );
}
