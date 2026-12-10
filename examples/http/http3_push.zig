//! HTTP/3 server push over QUIC/TLS.
//!
//! The server answers `/` with `parent` and pushes `/style.css` with `css` on
//! a promised push stream. The client sends MAX_PUSH_ID, reads the parent
//! response and then consumes the pushed response.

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

    const server_cid = [_]u8{ 0x70, 0x71, 0x72, 0x73 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .identity = .{
                    .certificate_chain = &.{&certificate_der},
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0x74} ** 32,
                .x25519_secret_key = [_]u8{0x75} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http3.runtime.HandshakeServer,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared.server) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(
            server_ptr: *netz.http3.runtime.HandshakeServer,
        ) !void {
            var session = try server_ptr.accept();
            defer session.deinit();

            var request = try session.receiveRequest();
            defer request.deinit(
                session.established.connection.endpoint.allocator,
            );
            // The client sends MAX_PUSH_ID(1) after connecting; pump the
            // connection until that control frame is visible.
            while (session.control.peer_max_push_id != 1) {
                try session.receiveRequestPacket();
            }

            const push = netz.http3.runtime.ServerPush{
                .push_id = 1,
                .request = .{
                    .method = "GET",
                    .path = "/style.css",
                    .authority = "localhost",
                },
                .response = .{
                    .status = 200,
                    .body = "css",
                },
            };
            _ = try session.sendResponseWithPush(
                request.stream_id,
                .{ .status = 200, .body = "parent" },
                push,
            );
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87 };
    const client_cid = [_]u8{ 0x88, 0x89, 0x8a, 0x8b };
    var client = try netz.http3.runtime.HandshakeClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{ .quic = .{ .max_datagram_size = 4096, .max_frames_per_datagram = 16 } },
        .{
            .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0x8c} ** 32,
                .x25519_secret_key = [_]u8{0x8d} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer client.deinit();

    try client.sendMaxPushId(1);
    const stream_id = try client.sendRequest(.{
        .method = "GET",
        .path = "/",
        .authority = "localhost",
    });

    var parent = try client.receiveResponse(stream_id);
    defer parent.deinit(allocator);
    if (!std.mem.eql(u8, parent.response.body, "parent")) {
        return error.UnexpectedBody;
    }

    var pushed = try client.receivePush();
    defer pushed.deinit(allocator);
    if (!std.mem.eql(u8, pushed.response.body, "css")) {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/3 server push ok: parent=parent pushed={s} push_stream={d}\n",
        .{ pushed.response.body, pushed.stream_id },
    );
}
