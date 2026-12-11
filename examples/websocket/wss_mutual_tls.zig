//! WSS mutual TLS with a pinned client identity.
//!
//! The TLS listener requires a client certificate (`client_auth`) and pins the
//! expected key; the vail-backed WSS client verifies the server and presents
//! its own certificate (`tls_identity.identity`). Both sides use the
//! deterministic test identity, so the example needs no files. The server
//! checks `peerCertificates()` before echoing, and the client checks the
//! server chain.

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
    const limits: netz.websocket.runtime.Limits = .{
        .max_head_bytes = 4096,
        .max_frame_bytes = 4096,
        .max_message_bytes = 4096,
    };

    var server = try netz.websocket.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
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
            .limits = limits,
        },
    );
    defer server.deinit();
    std.debug.print(
        "WSS mTLS server listening on wss://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.websocket.runtime.TlsServer,
        err: ?anyerror = null,
        peer_certificates: usize = 0,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept(.{
                .protocols = &.{"mtls.v1"},
                .require_subprotocol = true,
            });
            defer connection.close();
            const chain = connection.peerCertificates() orelse
                return error.MissingClientCertificate;
            self.peer_certificates = chain.len;
            var message = try connection.receiveMessage();
            defer message.deinit(self.server.allocator);
            try connection.sendText(message.payload);
            var close = try connection.receiveFrame();
            defer close.deinit(self.server.allocator);
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const uri = try std.fmt.allocPrint(
        allocator,
        "wss://localhost:{d}/mtls",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri);

    var client = try netz.websocket.runtime.Client.connectUriTls(
        allocator,
        io,
        uri,
        .{
            .protocols = &.{"mtls.v1"},
            .limits = limits,
            .tls_identity = .{
                .server_verifier = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                // The client certificate sent when the server requests one.
                .identity = .{
                    .certificate_chain = &certificate_chain,
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
            },
        },
        .{},
    );
    defer client.close();
    const server_chain = client.peerCertificates() orelse
        return error.MissingServerCertificate;
    if (server_chain.len != 1) return error.UnexpectedServerChain;

    try client.sendText("authenticated websocket");
    var echo = try client.receiveMessage();
    defer echo.deinit(allocator);
    if (!std.mem.eql(u8, echo.payload, "authenticated websocket")) {
        return error.UnexpectedPayload;
    }
    try client.sendClose(.normal_closure, "bye");

    server_task.await(io);
    if (server_state.err) |err| return err;
    if (server_state.peer_certificates != 1) {
        return error.MissingClientCertificate;
    }
    std.debug.print(
        "WSS mTLS ok: server saw {d} client cert, echo=\"{s}\"\n",
        .{ server_state.peer_certificates, echo.payload },
    );
}
