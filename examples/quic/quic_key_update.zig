//! QUIC 1-RTT key update.
//!
//! The client exchanges one stream message, rotates its send keys with
//! `initiateKeyUpdate`, and sends a second message under the new key phase.
//! The server follows the peer phase on receive and, per RFC 9001 section 6.2,
//! advances its own send keys before acknowledging. Both sides therefore
//! report one local and one peer update.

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

    const original_dcid = [_]u8{ 0x6b, 0x65, 0x79, 0x75, 0x70, 0x64, 0x61, 0x74 };
    const client_cid = [_]u8{ 0x6b, 0x65, 0x79, 0x01 };
    const server_cid = [_]u8{ 0x6b, 0x65, 0x79, 0x02 };
    const before = "before key update";
    const after = "after key update";

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );
    const certificate_chain = [_][]const u8{&certificate_der};
    const server_options: netz.quic.handshake.ServerOptions = .{
        .local_connection_id = &server_cid,
        .random = [_]u8{0x6c} ** 32,
        .x25519_secret_key = [_]u8{0x6d} ** 32,
        .max_crypto_buffer = 64 * 1024,
        .identity = .{
            .certificate_chain = &certificate_chain,
            .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
        },
    };

    const Shared = struct {
        allocator: std.mem.Allocator,
        endpoint: *netz.quic.runtime.Endpoint,
        options: netz.quic.handshake.ServerOptions,
        peer_updates: u64 = 0,
        local_updates: u64 = 0,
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

            try receiveStreamPayload(
                &established.connection,
                shared.allocator,
                0,
                before,
            );
            try sendStreamEcho(&established.connection, 0, before);

            try receiveStreamPayload(
                &established.connection,
                shared.allocator,
                4,
                after,
            );
            // The peer rotated its send keys; this side followed on receive
            // and advanced its own send phase before acknowledging.
            shared.peer_updates = established.peerKeyUpdateCount();
            shared.local_updates = established.localKeyUpdateCount();
            try sendStreamEcho(&established.connection, 4, after);
        }
    };

    var shared = Shared{
        .allocator = allocator,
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
            .random = [_]u8{0x6e} ** 32,
            .x25519_secret_key = [_]u8{0x6f} ** 32,
            .max_crypto_buffer = 64 * 1024,
        },
    );
    defer established.deinit();

    try established.connection.send(&.{.{ .stream = .{
        .stream_id = 0,
        .offset = 0,
        .data = before,
        .fin = true,
    } }});
    try receiveStreamPayload(
        &established.connection,
        allocator,
        0,
        before,
    );

    try established.initiateKeyUpdate();
    try established.connection.send(&.{.{ .stream = .{
        .stream_id = 4,
        .offset = 0,
        .data = after,
        .fin = true,
    } }});
    try receiveStreamPayload(
        &established.connection,
        allocator,
        4,
        after,
    );

    server_task.await(io);
    if (shared.err) |err| return err;
    if (established.localKeyUpdateCount() != 1) {
        return error.UnexpectedLocalKeyUpdateCount;
    }
    if (established.peerKeyUpdateCount() != 1) {
        return error.UnexpectedPeerKeyUpdateCount;
    }
    if (shared.peer_updates != 1 or shared.local_updates != 1) {
        return error.UnexpectedServerKeyUpdateCount;
    }
    std.debug.print(
        "QUIC key update ok: client local={d} peer={d}, " ++
            "server local={d} peer={d}\n",
        .{
            established.localKeyUpdateCount(),
            established.peerKeyUpdateCount(),
            shared.local_updates,
            shared.peer_updates,
        },
    );
}

fn sendStreamEcho(
    connection: *netz.quic.one_rtt.Connection,
    stream_id: u64,
    payload: []const u8,
) !void {
    try connection.send(&.{.{ .stream = .{
        .stream_id = stream_id,
        .offset = 0,
        .data = payload,
        .fin = true,
    } }});
}

/// Read packets until one carries the expected stream payload. ACK-only
/// packets and other control frames are consumed without disturbing keys.
fn receiveStreamPayload(
    connection: *netz.quic.one_rtt.Connection,
    allocator: std.mem.Allocator,
    stream_id: u64,
    expected: []const u8,
) !void {
    var attempts: usize = 0;
    while (attempts < 8) : (attempts += 1) {
        var packet = try connection.receivePacket();
        defer packet.deinit(allocator);
        for (packet.frames) |frame| {
            if (frame != .stream) continue;
            if (frame.stream.stream_id != stream_id) continue;
            if (!std.mem.eql(u8, frame.stream.data, expected)) {
                return error.UnexpectedPayload;
            }
            return;
        }
    }
    return error.MissingStreamPayload;
}
