//! WebTransport over HTTP/2 with a connection-wide TLS key update.
//!
//! Unlike the HTTP/3 session helper, the HTTP/2 rotation belongs to the
//! underlying h2 connection and is shared by every multiplexed session. The
//! client initiates one update; the server observes the peer counter before
//! echoing a DATAGRAM under the new key phase.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const key = try netz.tls.testing.serverKeyPair();
    const public_key = key.public_key.toUncompressedSec1();
    var certificate: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate,
        netz.tls.testing.certificate_base64,
    );
    const identity: @FieldType(
        netz.http2.runtime.TlsListenOptions,
        "identity",
    ) = .{
        .certificate_chain = &.{&certificate},
        .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key } },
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
            .protocol_policy = .tls13_only,
            .limits = .{
                .enable_connect_protocol = true,
                .webtransport = credit,
            },
        },
    );
    defer listener.deinit();
    std.debug.print(
        "WebTransport H2 key-update server listening on https://127.0.0.1:{d}\n",
        .{listener.address().ip4.port},
    );

    const ServerTask = struct {
        allocator: std.mem.Allocator,
        listener: *netz.http2.runtime.TlsServer,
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
            var accepted = try pending.acceptWithTimeout(
                .{},
                .fromSeconds(5),
            );
            pending_owned = false;
            defer accepted.deinit();
            const handle = accepted.handle;

            if (endpoint.peerKeyUpdateCount() != 0) {
                return error.UnexpectedInitialKeyUpdate;
            }
            try expectDatagram(&endpoint, handle, "before");
            try endpoint.sendDatagramWithTimeout(handle, "ack-before", .fromSeconds(5));
            try expectDatagram(&endpoint, handle, "after");
            if (endpoint.peerKeyUpdateCount() != 1) {
                return error.MissingPeerKeyUpdate;
            }
            try endpoint.sendDatagramWithTimeout(handle, "ack-after", .fromSeconds(5));
            std.debug.print(
                "server observed peer key update #{d} (local #{d})\n",
                .{
                    endpoint.peerKeyUpdateCount(),
                    endpoint.localKeyUpdateCount(),
                },
            );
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
            .protocol_policy = .tls13_only,
        },
        .{ .max_sessions = 1 },
        .fromSeconds(5),
    );
    defer client.deinit();

    var attempt = try client.connectAttemptWithTimeout(.{
        .path = "/key-update",
        .authority = "localhost",
    }, .fromSeconds(5));
    var attempt_owned = true;
    defer if (attempt_owned) attempt.deinit();
    var accepted = try attempt.requireAccepted();
    attempt_owned = false;
    defer accepted.deinit();
    const handle = accepted.handle;

    try client.sendDatagramWithTimeout(handle, "before", .fromSeconds(5));
    try expectDatagram(&client, handle, "ack-before");

    if (client.localKeyUpdateCount() != 0) {
        return error.UnexpectedInitialKeyUpdate;
    }
    try client.initiateKeyUpdate();
    if (client.localKeyUpdateCount() != 1) {
        return error.MissingLocalKeyUpdate;
    }
    try client.sendDatagramWithTimeout(handle, "after", .fromSeconds(5));
    try expectDatagram(&client, handle, "ack-after");

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebTransport H2 key update ok: local #{d}, peer #{d}\n",
        .{
            client.localKeyUpdateCount(),
            client.peerKeyUpdateCount(),
        },
    );
}

fn expectDatagram(endpoint: anytype, handle: anytype, expected: []const u8) !void {
    while (true) {
        var event = try endpoint.receiveWithTimeout(handle, .fromSeconds(5));
        defer event.deinit();
        switch (event.value) {
            .datagram => |data| {
                if (!std.mem.eql(u8, data, expected)) {
                    return error.UnexpectedDatagram;
                }
                return;
            },
            .progress, .draining => {},
            else => return error.UnexpectedEvent,
        }
    }
}
