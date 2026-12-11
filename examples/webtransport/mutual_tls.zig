//! WebTransport over HTTP/3 with mutual TLS.
//!
//! The server requires an authenticated client certificate
//! (`handshake.client_auth`) and pins the expected key; the client verifies the
//! server and presents its own certificate (`handshake.client_identity`). Both
//! sides use the deterministic test identity, so the example needs no files.
//! After the session opens, the server checks `peerCertificates()` and echoes
//! one DATAGRAM.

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

    const server_cid = [_]u8{ 0x77, 0x74, 0x32, 0x01 };
    var server = try netz.webtransport.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .http3 = .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 8,
        } } },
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
                .random = [_]u8{0x72} ** 32,
                .x25519_secret_key = [_]u8{0x73} ** 32,
            },
        },
    );
    defer server.deinit();
    std.debug.print(
        "WebTransport mTLS server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.webtransport.runtime.HandshakeServer,
        allocator: std.mem.Allocator,
        peer_certificates: usize = 0,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var session = try self.server.accept();
            defer session.deinit();
            const peer = session.peerCertificates() orelse
                return error.MissingClientCertificate;
            self.peer_certificates = peer.len;
            var datagram = try session.receiveDatagramWithTimeout(
                .fromSeconds(5),
            );
            defer datagram.deinit(self.allocator);
            try session.sendDatagramWithTimeout(
                datagram.datagram.payload,
                .fromSeconds(5),
            );
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x77, 0x74, 0x32, 0x02, 0x77, 0x74, 0x32, 0x03 };
    const client_cid = [_]u8{ 0x77, 0x74, 0x32, 0x04 };
    var client = try netz.webtransport.runtime.HandshakeClientSession.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{
            .authority = "localhost",
            .path = "/mtls",
            .limits = .{ .http3 = .{ .quic = .{
                .max_datagram_size = 4096,
                .max_frames_per_datagram = 8,
            } } },
            .h3 = .{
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
                    .random = [_]u8{0x74} ** 32,
                    .x25519_secret_key = [_]u8{0x75} ** 32,
                },
            },
        },
    );
    defer client.deinit();

    try client.sendDatagramWithTimeout("mTLS", .fromSeconds(5));
    var datagram = try client.receiveDatagramWithTimeout(.fromSeconds(5));
    defer datagram.deinit(allocator);
    if (!std.mem.eql(u8, datagram.datagram.payload, "mTLS")) {
        return error.UnexpectedDatagram;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    if (server_state.peer_certificates == 0) {
        return error.MissingClientCertificate;
    }
    std.debug.print(
        "WebTransport mTLS ok: server saw {d} client cert, echo=\"{s}\"\n",
        .{ server_state.peer_certificates, datagram.datagram.payload },
    );
}
