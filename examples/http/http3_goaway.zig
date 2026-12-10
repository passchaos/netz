//! HTTP/3 graceful shutdown with a server GOAWAY.
//!
//! The server announces a shutdown bound before serving the request. A request
//! below the identifier is still processed; the client can classify a higher
//! stream as safe to retry and must not reuse the connection.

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

    const server_cid = [_]u8{ 0x90, 0xa1, 0xa2, 0xa3 };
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
                .random = [_]u8{0xa4} ** 32,
                .x25519_secret_key = [_]u8{0xa5} ** 32,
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
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var session = try shared.server.accept();
            defer session.deinit();
            // Announce the shutdown bound first: stream 0 is below the
            // identifier and is still served, while stream 4 and above is
            // guaranteed not to have been processed.
            try session.sendGoAway(4);
            var request = try session.receiveRequest();
            defer request.deinit(
                session.established.connection.endpoint.allocator,
            );
            try session.sendResponse(request.stream_id, .{
                .status = 200,
                .body = "last",
            });
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{
        0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
    };
    const client_cid = [_]u8{ 0xae, 0xaf, 0xb0, 0xb1 };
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
                .random = [_]u8{0xb2} ** 32,
                .x25519_secret_key = [_]u8{0xb3} ** 32,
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
    server_task.await(io);
    if (shared.err) |err| return err;

    const peer_goaway = client.peerGoAwayId() orelse
        return error.MissingGoAway;
    if (peer_goaway != 4) return error.UnexpectedGoAway;
    if (client.goAwayRetryDisposition(0) != .may_have_been_processed) {
        return error.UnexpectedDisposition;
    }
    if (client.goAwayRetryDisposition(8) != .safe_to_retry) {
        return error.UnexpectedDisposition;
    }
    if (client.isReusable()) return error.UnexpectedReuse;
    std.debug.print(
        "HTTP/3 GOAWAY ok: peer_goaway={d} served_stream={d} " ++
            "retry(8)=safe_to_retry reusable=false\n",
        .{ peer_goaway, stream },
    );
}
