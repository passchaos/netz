//! WebTransport over HTTP/2 application-level rejection.
//!
//! The server receives the capsule CONNECT, applies a policy, and rejects it
//! with a non-2xx response body. `connectAttemptWithTimeout` preserves that
//! response so the client can inspect `status()`/`body()` instead of treating
//! the rejection as a transport failure.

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
                .{ .max_sessions = 1 },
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
        .path = "/denied",
        .authority = "localhost",
    }, .fromSeconds(5));
    defer attempt.deinit();
    if (attempt.accepted()) return error.UnexpectedAccept;
    if (attempt.status() != 403) return error.UnexpectedStatus;
    if (!std.mem.eql(u8, attempt.body(), "denied by policy")) {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebTransport H2 rejection ok: status={d} body=\"{s}\"\n",
        .{ attempt.status(), attempt.body() },
    );
}
