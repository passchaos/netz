//! QUIC batched packet submission with `Connection.sendMany`.
//!
//! The client submits two logical packets in one call, each carrying one
//! STREAM frame on a different bidirectional stream. The server consumes both,
//! echoes them with another `sendMany`, and the client verifies both echoes.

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

    const original_dcid = [_]u8{
        0x62, 0x61, 0x74, 0x63, 0x68, 0x30, 0x30, 0x31,
    };
    const client_cid = [_]u8{ 0x62, 0x61, 0x74, 0x01 };
    const server_cid = [_]u8{ 0x62, 0x61, 0x74, 0x02 };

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
        .random = [_]u8{0x62} ** 32,
        .x25519_secret_key = [_]u8{0x63} ** 32,
        .max_crypto_buffer = 64 * 1024,
        .identity = .{
            .certificate_chain = &certificate_chain,
            .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
        },
    };

    const Shared = struct {
        endpoint: *netz.quic.runtime.Endpoint,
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

            try receiveStreams(
                &established.connection,
                shared.endpoint.allocator,
                "one",
                "two",
            );
            try established.connection.sendMany(&.{
                &.{.{ .stream = .{
                    .stream_id = 0,
                    .offset = 0,
                    .data = "echo-one",
                    .fin = true,
                } }},
                &.{.{ .stream = .{
                    .stream_id = 4,
                    .offset = 0,
                    .data = "echo-two",
                    .fin = true,
                } }},
            });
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
            .random = [_]u8{0x64} ** 32,
            .x25519_secret_key = [_]u8{0x65} ** 32,
            .max_crypto_buffer = 64 * 1024,
        },
    );
    defer established.deinit();

    try established.connection.sendMany(&.{
        &.{.{ .stream = .{
            .stream_id = 0,
            .offset = 0,
            .data = "one",
            .fin = true,
        } }},
        &.{.{ .stream = .{
            .stream_id = 4,
            .offset = 0,
            .data = "two",
            .fin = true,
        } }},
    });
    try receiveStreams(
        &established.connection,
        allocator,
        "echo-one",
        "echo-two",
    );

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "QUIC batch send ok: packets=2 streams=2 echoed\n",
        .{},
    );
}

/// Read packets until both expected stream payloads arrive. ACK-only packets
/// and control frames are consumed without affecting the streams.
fn receiveStreams(
    connection: *netz.quic.one_rtt.Connection,
    allocator: std.mem.Allocator,
    first: []const u8,
    second: []const u8,
) !void {
    var saw_first = false;
    var saw_second = false;
    var attempts: usize = 0;
    while (!saw_first or !saw_second) : (attempts += 1) {
        if (attempts >= 16) return error.MissingStreamPayload;
        var packet = try connection.receivePacket();
        defer packet.deinit(allocator);
        for (packet.frames) |frame| {
            if (frame != .stream) continue;
            const stream = frame.stream;
            if (stream.stream_id == 0 and
                std.mem.eql(u8, stream.data, first))
            {
                saw_first = true;
            }
            if (stream.stream_id == 4 and
                std.mem.eql(u8, stream.data, second))
            {
                saw_second = true;
            }
        }
    }
}
