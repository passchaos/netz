//! HTTP/3 client GOAWAY.
//!
//! After one normal response the client announces a GOAWAY push-ID bound; the
//! server observes the peer's control-stream frame. This is the client-side
//! counterpart to the server GOAWAY example.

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

    const server_cid = [_]u8{ 0x63, 0x67, 0x6f, 0x01 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .identity = .{
                    .certificate_chain = &certificate_chain,
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0x63} ** 32,
                .x25519_secret_key = [_]u8{0x64} ** 32,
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
        peer_goaway: ?u64 = null,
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
            try session.sendResponse(request.stream_id, .{
                .status = 200,
                .body = "last",
            });

            // Keep servicing the connection until the client's GOAWAY is
            // visible on the server control stream.
            while (session.control.peer_goaway_id == null) {
                try session.receiveRequestPacket();
            }
            shared.peer_goaway = session.control.peer_goaway_id;
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{
        0x63, 0x67, 0x6f, 0x02, 0x63, 0x67, 0x6f, 0x03,
    };
    const client_cid = [_]u8{ 0x63, 0x67, 0x6f, 0x04 };
    var client = try netz.http3.runtime.HandshakeClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{
            .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0x65} ** 32,
                .x25519_secret_key = [_]u8{0x66} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer client.deinit();

    const stream = try client.sendRequest(.{
        .method = "GET",
        .path = "/last",
        .authority = "localhost",
    });
    var response = try client.receiveResponse(stream);
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.response.body, "last")) {
        return error.UnexpectedBody;
    }

    // A client GOAWAY carries the largest push ID it will accept; zero means
    // no further pushes.
    try client.sendGoAway(0);

    server_task.await(io);
    if (shared.err) |err| return err;
    const peer_goaway = shared.peer_goaway orelse
        return error.MissingClientGoAway;
    if (peer_goaway != 0) return error.UnexpectedGoAway;
    std.debug.print(
        "HTTP/3 client GOAWAY ok: push_id=0 observed by server\n",
        .{},
    );
}
