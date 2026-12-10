//! HTTP/3 mutual TLS: client certificates over QUIC/TLS 1.3.
//!
//! The server requires an authenticated client certificate
//! (`handshake.client_auth`) and pins the expected key; the client verifies
//! the server and presents its own certificate (`handshake.client_identity`).
//! Both sides use the deterministic test identity, so the example needs no
//! files. The server inspects `HandshakeServerSession.peerCertificates()`
//! before answering.
//!
//! The unified HTTP facade covers the same option through
//! `http3.handshake.handshake.client_identity`.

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
    const certificate_chain = [_][]const u8{&certificate_der};

    const server_cid = [_]u8{ 0x50, 0x51, 0x52, 0x53 };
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
                // Require a client certificate and trust exactly this key.
                .client_auth = .{ .verifier = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                } },
                .random = [_]u8{0x54} ** 32,
                .x25519_secret_key = [_]u8{0x55} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/3 mTLS server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const Shared = struct {
        server: *netz.http3.runtime.HandshakeServer,
        peer_certificates: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            shared.runFallible() catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var session = try shared.server.accept();
            defer session.deinit();
            const chain = session.peerCertificates() orelse
                return error.MissingClientCertificate;
            shared.peer_certificates = chain.len;

            var request = try session.receiveRequest();
            defer request.deinit(
                session.established.connection.endpoint.allocator,
            );
            try session.sendResponse(request.stream_id, .{
                .status = 200,
                .headers = &.{.{
                    .name = "content-type",
                    .value = "text/plain",
                }},
                .body = "hello from HTTP/3 mutual TLS",
            });
        }
    };
    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    const uri_text = try std.fmt.allocPrint(
        allocator,
        "https://127.0.0.1:{d}/mtls",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri_text);
    const uri = try std.Uri.parse(uri_text);

    const original_dcid = [_]u8{ 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67 };
    const client_cid = [_]u8{ 0x68, 0x69, 0x6a, 0x6b };
    var response = try netz.http3.runtime.HandshakeClient.requestUri(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        uri,
        .{ .method = "GET" },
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
                // The client certificate sent when the server requests one.
                .client_identity = .{
                    .certificate_chain = &certificate_chain,
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0x6c} ** 32,
                .x25519_secret_key = [_]u8{0x6d} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer response.deinit(allocator);

    server_task.await(io);
    if (shared.err) |err| return err;

    std.debug.print("HTTP/3 mTLS {d}: {s} (server saw {d} client cert)\n", .{
        response.response.status,
        response.response.body,
        shared.peer_certificates,
    });
}
