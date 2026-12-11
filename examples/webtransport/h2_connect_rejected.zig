//! WebTransport over HTTP/2 application-level rejection.
//!
//! The server receives the capsule CONNECT, applies a policy, and rejects it
//! with a non-2xx response body. `connectAttemptWithTimeout` preserves that
//! response so the client can inspect `status()`/`body()` instead of treating
//! the rejection as a transport failure. The same connection then accepts the
//! next CONNECT and echoes one DATAGRAM.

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
        "WebTransport H2 rejection server listening on https://127.0.0.1:{d}\n",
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
                .{ .max_sessions = 2 },
                .fromSeconds(5),
            );
            defer endpoint.deinit();
            var pending = try endpoint.receiveRequestWithTimeout(
                .fromSeconds(5),
            );
            var pending_owned = true;
            defer if (pending_owned) pending.deinit();
            std.debug.print(
                "server received CONNECT path={s}\n",
                .{pending.path()},
            );
            try pending.rejectWithTimeout(.{
                .status = 403,
                .body = "denied by policy",
            }, .fromSeconds(5));
            pending_owned = false;

            // The rejection consumed only that CONNECT stream; the same
            // connection accepts the next request.
            var next = try endpoint.receiveRequestWithTimeout(
                .fromSeconds(5),
            );
            var next_owned = true;
            defer if (next_owned) next.deinit();
            std.debug.print(
                "server accepted CONNECT path={s} after rejection\n",
                .{next.path()},
            );
            var accepted = try next.acceptWithTimeout(
                .{},
                .fromSeconds(5),
            );
            next_owned = false;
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
            .protocol_policy = .tls13_only,
        },
        .{ .max_sessions = 2 },
        .fromSeconds(5),
    );
    defer client.deinit();

    var attempt = try client.connectAttemptWithTimeout(.{
        .path = "/denied",
        .authority = "localhost",
    }, .fromSeconds(5));
    defer attempt.deinit();
    if (attempt.accepted()) return error.UnexpectedAccept;
    if (attempt.status() != 403) return error.UnexpectedStatus;
    if (!std.mem.eql(u8, attempt.body(), "denied by policy")) {
        return error.UnexpectedBody;
    }

    // The rejected CONNECT stream does not retire the endpoint connection.
    var allowed = try client.connectAttemptWithTimeout(.{
        .path = "/allowed",
        .authority = "localhost",
    }, .fromSeconds(5));
    var allowed_owned = true;
    defer if (allowed_owned) allowed.deinit();
    var accepted = try allowed.requireAccepted();
    allowed_owned = false;
    defer accepted.deinit();
    try client.sendDatagramWithTimeout(
        accepted.handle,
        "after rejection",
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
                if (!std.mem.eql(u8, data, "after rejection")) {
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
    std.debug.print(
        "WebTransport H2 rejection ok: rejected /denied, accepted /allowed, echoed \"after rejection\"\n",
        .{},
    );
}
