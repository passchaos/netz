//! HTTP/2 mutual TLS with a pinned client identity.
//!
//! The TLS listener requires a client certificate (`client_auth`) and pins the
//! expected key; the client verifies the server and presents its own
//! certificate (`client_identity`). Both sides use the deterministic test
//! identity, so the example needs no files. The server checks
//! `peerCertificates()` before answering, and the client checks the server
//! chain.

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
    const limits: netz.http2.runtime.Limits = .{
        .max_frame_payload = 4096,
        .max_body_bytes = 4096,
    };

    var server = try netz.http2.runtime.TlsServer.listen(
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
        "HTTP/2 mTLS server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http2.runtime.TlsServer,
        allocator: std.mem.Allocator,
        peer_certificates: usize = 0,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept();
            defer connection.close();
            const chain = connection.peerCertificates() orelse
                return error.MissingClientCertificate;
            self.peer_certificates = chain.len;
            var request = try connection.readRequest();
            defer request.deinit(self.allocator);
            try connection.writeResponse(request.stream_id, .{
                .body = "authenticated h2",
                .request_method = request.method,
            });
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var client = try netz.http2.runtime.Client.connectTlsHost(
        allocator,
        io,
        "localhost",
        server.address().ip4.port,
        limits,
        .{
            .server_verifier = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            // The client certificate sent when the server requests one.
            .client_identity = .{
                .certificate_chain = &certificate_chain,
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
        },
    );
    defer client.close();
    const server_chain = client.peerCertificates() orelse
        return error.MissingServerCertificate;
    if (server_chain.len != 1) return error.UnexpectedServerChain;

    var response = try client.request(.{ .path = "/mtls" });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.body, "authenticated h2")) {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    if (server_state.peer_certificates != 1) {
        return error.MissingClientCertificate;
    }
    std.debug.print(
        "HTTP/2 mTLS ok: server saw {d} client cert, body=\"{s}\"\n",
        .{ server_state.peer_certificates, response.body },
    );
}
