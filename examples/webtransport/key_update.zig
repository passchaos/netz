//! WebTransport over HTTP/3 with an explicit TLS 1.3 key update.
//!
//! The client initiates a key update, then sends a DATAGRAM under the new key
//! phase. The server processes the KeyUpdate before the DATAGRAM, observes
//! `peerKeyUpdateCount() == 1`, and echoes. This is the session-level wrapper
//! around the same QUIC primitive shown by `run-quic-key-update`.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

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

    const original_dcid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8 };
    const client_cid = [_]u8{ 0xb9, 0xba, 0xbb, 0xbc };
    const server_cid = [_]u8{ 0xbd, 0xbe, 0xbf, 0xc0 };

    var server = try netz.webtransport.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .http3 = .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 8,
        } } },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
            .random = [_]u8{0xc1} ** 32,
            .x25519_secret_key = [_]u8{0xc2} ** 32,
        } },
    );
    defer server.deinit();
    std.debug.print(
        "WebTransport key-update server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.webtransport.runtime.HandshakeServer,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var session = try self.server.accept();
            defer session.deinit();
            if (session.peerKeyUpdateCount() != 0) {
                return error.UnexpectedInitialKeyUpdate;
            }
            var received = try session.receiveDatagramWithTimeout(
                .fromSeconds(5),
            );
            defer received.deinit(self.allocator);
            if (session.peerKeyUpdateCount() != 1) {
                return error.MissingPeerKeyUpdate;
            }
            try session.sendDatagram(received.datagram.payload);
            std.debug.print(
                "server observed peer key update #{d}\n",
                .{session.peerKeyUpdateCount()},
            );
        }
    };
    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var client = try netz.webtransport.runtime.HandshakeClientSession.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{
            .authority = "localhost",
            .path = "/wt-key-update",
            .limits = .{ .http3 = .{ .quic = .{
                .max_datagram_size = 4096,
                .max_frames_per_datagram = 8,
            } } },
            .h3 = .{ .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0xc3} ** 32,
                .x25519_secret_key = [_]u8{0xc4} ** 32,
            } },
        },
    );
    defer client.deinit();

    if (client.localKeyUpdateCount() != 0) {
        return error.UnexpectedInitialKeyUpdate;
    }
    try client.initiateKeyUpdate();
    if (client.localKeyUpdateCount() != 1) {
        return error.MissingLocalKeyUpdate;
    }

    try client.sendDatagram("hello after key update");
    var owned = try client.receiveDatagramWithTimeout(.fromSeconds(5));
    defer owned.deinit(allocator);

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebTransport key update ok: local #{d}, awaiting_ack={}, echo=\"{s}\"\n",
        .{
            client.localKeyUpdateCount(),
            client.keyUpdateAwaitingAck(),
            owned.datagram.payload,
        },
    );
}
