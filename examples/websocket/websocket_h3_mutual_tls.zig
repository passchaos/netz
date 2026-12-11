//! WebSocket over HTTP/3 (RFC 9220) with mutual TLS.
//!
//! The QUIC/TLS server requires a client certificate (`client_auth`) and pins
//! the expected key; the client verifies the server and presents its own
//! certificate (`client_identity`). Both sides use the deterministic test
//! identity, so the example needs no files. The server checks
//! `peerCertificates()` before echoing, and the client checks the server chain.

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

    const server_cid = [_]u8{ 0x77, 0x74, 0x33, 0x01 };
    var server = try netz.websocket.runtime.H3Server.bind(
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
                .random = [_]u8{0x72} ** 32,
                .x25519_secret_key = [_]u8{0x73} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
        },
    );
    defer server.deinit();
    std.debug.print(
        "RFC 9220 mTLS server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.websocket.runtime.H3Server,
        allocator: std.mem.Allocator,
        peer_certificates: usize = 0,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.acceptWithTimeout(
                .{ .protocols = &.{"echo.v1"} },
                .fromSeconds(5),
            );
            defer connection.close();
            defer closeIgnoringEvents(&connection, self.allocator);
            const chain = connection.peerCertificates() orelse
                return error.MissingClientCertificate;
            self.peer_certificates = chain.len;
            var message = try connection.receiveMessageWithTimeout(
                .fromSeconds(5),
            );
            defer message.deinit(self.allocator);
            try connection.sendText(message.payload);
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x77, 0x74, 0x33, 0x02, 0x77, 0x74, 0x33, 0x03 };
    const client_cid = [_]u8{ 0x77, 0x74, 0x33, 0x04 };
    var connection = try netz.websocket.runtime.H3Client.connect(
        allocator,
        io,
        .{ .ip4 = .unspecified(0) },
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
                // The client certificate sent when the server requests one.
                .client_identity = .{
                    .certificate_chain = &certificate_chain,
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0x74} ** 32,
                .x25519_secret_key = [_]u8{0x75} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
        },
        .{
            .authority = "localhost",
            .path = "/mtls",
            .protocols = &.{"echo.v1"},
        },
    );
    defer connection.close();
    defer closeIgnoringEvents(&connection, allocator);
    const server_chain = connection.peerCertificates() orelse
        return error.MissingServerCertificate;
    if (server_chain.len != 1) return error.UnexpectedServerChain;

    try connection.sendMessage(.text, "authenticated websocket");
    var reply = try connection.receiveMessageWithTimeout(.fromSeconds(5));
    defer reply.deinit(allocator);
    if (!std.mem.eql(u8, reply.payload, "authenticated websocket")) {
        return error.UnexpectedPayload;
    }
    var close_event = connection.closeWithTimeout(
        .{ .code = .normal_closure, .reason = "bye" },
        .fromSeconds(1),
    ) catch null;
    if (close_event) |*event| event.deinit(allocator);

    server_task.await(io);
    if (server_state.err) |err| return err;
    if (server_state.peer_certificates != 1) {
        return error.MissingClientCertificate;
    }
    std.debug.print(
        "RFC 9220 mTLS ok: server saw {d} client cert, echo=\"{s}\"\n",
        .{ server_state.peer_certificates, reply.payload },
    );
}

/// Close-handshake events own the surfaced Close or in-flight application
/// frame; release them even when the example does not inspect the result.
fn closeIgnoringEvents(connection: anytype, allocator: std.mem.Allocator) void {
    var event = connection.closeWithTimeout(null, .fromSeconds(1)) catch return;
    event.deinit(allocator);
}
