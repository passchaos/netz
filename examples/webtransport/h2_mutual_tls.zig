//! WebTransport over HTTP/2 capsules with mutual TLS.
//!
//! The TLS listener requires a client certificate (`client_auth`) and pins the
//! expected key; the endpoint client verifies the server and presents its own
//! certificate (`client_identity`). Both sides use the deterministic test
//! identity, so the example needs no files. The server checks the pending
//! request's `peerCertificates()` before accepting and echoes one DATAGRAM.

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
    const identity: @FieldType(
        netz.http2.runtime.TlsListenOptions,
        "identity",
    ) = .{
        .certificate_chain = &certificate_chain,
        .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
    };
    const credit: netz.http2.WebTransportSettings = .{
        .enabled = true,
        .max_data = 8192,
        .max_stream_data_uni = 2048,
        .max_stream_data_bidi_local = 2048,
        .max_stream_data_bidi_remote = 2048,
        .max_streams_uni = 8,
        .max_streams_bidi = 8,
    };

    var listener = try netz.http2.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .identity = identity,
            // Require a client certificate and trust exactly this key.
            .client_auth = .{ .verifier = .{
                .pinned_ecdsa_p256_public_key = public_key,
            } },
            .protocol_policy = .tls13_only,
            .limits = .{
                .enable_connect_protocol = true,
                .webtransport = credit,
            },
        },
    );
    defer listener.deinit();
    std.debug.print(
        "WebTransport H2 mTLS server listening on https://127.0.0.1:{d}\n",
        .{listener.address().ip4.port},
    );

    const ServerTask = struct {
        allocator: std.mem.Allocator,
        listener: *netz.http2.runtime.TlsServer,
        peer_certificates: usize = 0,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var endpoint = try netz.webtransport.h2.EndpointServer
                .acceptTlsConnectionWithTimeout(
                self.allocator,
                self.listener,
                .{ .max_sessions = 1 },
                .fromSeconds(5),
            );
            defer endpoint.deinit();
            var pending = try endpoint.receiveRequestWithTimeout(
                .fromSeconds(5),
            );
            var pending_owned = true;
            defer if (pending_owned) pending.deinit();
            const chain = pending.peerCertificates() orelse
                return error.MissingClientCertificate;
            self.peer_certificates = chain.len;
            var accepted = try pending.acceptWithTimeout(
                .{},
                .fromSeconds(5),
            );
            pending_owned = false;
            defer accepted.deinit();
            while (true) {
                var event = try endpoint.receiveWithTimeout(
                    accepted.handle,
                    .fromSeconds(5),
                );
                defer event.deinit();
                switch (event.value) {
                    .datagram => |data| try endpoint.sendDatagramWithTimeout(
                        accepted.handle,
                        data,
                        .fromSeconds(5),
                    ),
                    .closed => break,
                    .progress, .draining => {},
                    else => return error.UnexpectedEvent,
                }
            }
        }
    };
    var server_state = ServerTask{
        .allocator = allocator,
        .listener = &listener,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var client = try netz.webtransport.h2.EndpointClient
        .connectTlsAddressWithTimeout(
        allocator,
        io,
        listener.address(),
        "localhost",
        "localhost",
        .{ .enable_connect_protocol = true, .webtransport = credit },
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
            .protocol_policy = .tls13_only,
        },
        .{ .max_sessions = 1 },
        .fromSeconds(5),
    );
    defer client.deinit();
    const server_chain = client.peerCertificates() orelse
        return error.MissingServerCertificate;
    if (server_chain.len != 1) return error.UnexpectedServerChain;

    var attempt = try client.connectAttemptWithTimeout(.{
        .path = "/mtls",
        .authority = "localhost",
    }, .fromSeconds(5));
    var attempt_owned = true;
    defer if (attempt_owned) attempt.deinit();
    var accepted = try attempt.requireAccepted();
    attempt_owned = false;
    defer accepted.deinit();
    try client.sendDatagramWithTimeout(
        accepted.handle,
        "mTLS",
        .fromSeconds(5),
    );
    var echoed = false;
    while (!echoed) {
        var event = try client.receiveWithTimeout(
            accepted.handle,
            .fromSeconds(5),
        );
        defer event.deinit();
        switch (event.value) {
            .datagram => |data| {
                if (!std.mem.eql(u8, data, "mTLS")) {
                    return error.UnexpectedDatagram;
                }
                echoed = true;
            },
            .progress, .draining => {},
            else => return error.UnexpectedEvent,
        }
    }
    try client.closeWithTimeout(accepted.handle, 0, "done", .fromSeconds(5));
    _ = try client.removeWithTimeout(accepted.handle, .fromSeconds(5));

    server_task.await(io);
    if (server_state.err) |err| return err;
    if (server_state.peer_certificates == 0) {
        return error.MissingClientCertificate;
    }
    std.debug.print(
        "WebTransport H2 mTLS ok: server saw {d} client cert, echo=\"mTLS\"\n",
        .{server_state.peer_certificates},
    );
}
