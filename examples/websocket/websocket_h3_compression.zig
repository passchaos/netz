//! RFC 7692 permessage-deflate over RFC 9220 WebSocket-on-HTTP/3.
//!
//! Both peers enable compression on the Extended CONNECT handshake and verify
//! that the extension was negotiated before exchanging a compressible text
//! message through the negotiated contexts.

const std = @import("std");
const netz = @import("netz");

const payload = "compressible websocket payload " ** 32;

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

    const server_cid = [_]u8{ 0x77, 0x73, 0x63, 0x01 };
    var server = try netz.websocket.runtime.H3Server.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
            .random = [_]u8{0x61} ** 32,
            .x25519_secret_key = [_]u8{0x62} ** 32,
            .max_crypto_buffer = 64 * 1024,
        } },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.websocket.runtime.H3Server,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.acceptWithTimeout(.{
                .protocols = &.{"echo.v1"},
                .enable_permessage_deflate = true,
                .client_max_window_bits = 15,
                .server_max_window_bits = 15,
                .compression_threshold = 0,
            }, .fromSeconds(5));
            defer connection.close();
            defer closeIgnoringEvents(&connection, self.allocator);
            if (!connection.compressionNegotiated()) {
                return error.MissingCompression;
            }
            var message = try connection.receiveMessageWithTimeout(
                .fromSeconds(5),
            );
            defer message.deinit(self.allocator);
            if (!std.mem.eql(u8, message.payload, payload)) {
                return error.UnexpectedMessage;
            }
            try connection.sendText(message.payload);
        }
    };

    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{
        0x77, 0x73, 0x63, 0x02, 0x77, 0x73, 0x63, 0x03,
    };
    const client_cid = [_]u8{ 0x77, 0x73, 0x63, 0x04 };
    var connection = try netz.websocket.runtime.H3Client.connect(
        allocator,
        io,
        .{ .ip4 = .unspecified(0) },
        server.address(),
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{ .handshake = .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0x63} ** 32,
            .x25519_secret_key = [_]u8{0x64} ** 32,
            .max_crypto_buffer = 64 * 1024,
        } },
        .{
            .authority = "localhost",
            .path = "/compressed",
            .protocols = &.{"echo.v1"},
            .enable_permessage_deflate = true,
            .client_max_window_bits = 15,
            .server_max_window_bits = 15,
            .compression_threshold = 0,
        },
    );
    defer connection.close();
    defer closeIgnoringEvents(&connection, allocator);
    if (!connection.compressionNegotiated()) {
        return error.MissingCompression;
    }

    try connection.sendText(payload);
    var reply = try connection.receiveMessageWithTimeout(.fromSeconds(5));
    defer reply.deinit(allocator);
    if (!std.mem.eql(u8, reply.payload, payload)) {
        return error.UnexpectedMessage;
    }
    var close_event = connection.closeWithTimeout(
        .{ .code = .normal_closure, .reason = "bye" },
        .fromSeconds(1),
    ) catch null;
    if (close_event) |*event| event.deinit(allocator);
    if (!connection.closeSent()) return error.MissingCloseSent;

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket H3 permessage-deflate ok: message={d} bytes negotiated\n",
        .{payload.len},
    );
}

/// Close-handshake events own the surfaced Close or in-flight application
/// frame; release them even when the example does not inspect the result.
fn closeIgnoringEvents(connection: anytype, allocator: std.mem.Allocator) void {
    var event = connection.closeWithTimeout(null, .fromSeconds(1)) catch return;
    event.deinit(allocator);
}
