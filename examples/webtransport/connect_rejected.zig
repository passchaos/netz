//! WebTransport over HTTP/3 application-level rejection.
//!
//! The server receives the Extended CONNECT, applies a policy, and rejects it
//! with a non-2xx response body. `connectSessionAttemptWithTimeout` preserves
//! that response so the client can inspect `status()`/`body()` instead of
//! treating the rejection as a transport failure. A complete rejection
//! restores the caller-owned HTTP/3 client, and the same connection then
//! accepts the next session.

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

    const server_cid = [_]u8{ 0x61, 0x62, 0x63, 0x64 };
    var server = try netz.webtransport.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .http3 = .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 8,
        } } },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
            },
            .random = [_]u8{0x65} ** 32,
            .x25519_secret_key = [_]u8{0x66} ** 32,
        } },
    );
    defer server.deinit();
    std.debug.print(
        "WebTransport rejection server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.webtransport.runtime.HandshakeServer,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            // Admit once at the session level so both CONNECTs share one
            // QUIC connection; the server-level helper accepts a new
            // connection per request.
            var h3_session = try self.server.h3.accept();
            var h3_owned = true;
            defer if (h3_owned) h3_session.deinit();
            var pending = try netz.webtransport.runtime.HandshakeServer
                .receiveSessionRequestFromSession(
                &h3_session,
                self.server.limits,
            );
            var pending_owned = true;
            defer if (pending_owned) pending.deinit();
            std.debug.print(
                "server received CONNECT path={s}\n",
                .{pending.request.request.path},
            );
            // A successful rejection consumes the pending session and returns
            // the owner of the rejected request; `deinit` restores the
            // session instead of closing it.
            var rejected = try pending.rejectWithBody(
                403,
                &.{.{ .name = "x-policy", .value = "denied" }},
                "denied by policy",
                &.{.{ .name = "x-final", .value = "true" }},
            );
            pending_owned = false;
            rejected.deinit();

            // The rejection consumed only that CONNECT stream; the same
            // connection accepts the next session.
            var next = try netz.webtransport.runtime.HandshakeServer
                .receiveSessionRequestFromSession(
                &h3_session,
                self.server.limits,
            );
            var next_owned = true;
            defer if (next_owned) next.deinit();
            std.debug.print(
                "server accepted CONNECT path={s} after rejection\n",
                .{next.request.request.path},
            );
            var accepted = try next.accept();
            next_owned = false;
            h3_owned = false;
            defer accepted.deinit();
            var datagram = try accepted.receiveDatagramWithTimeout(
                .fromSeconds(5),
            );
            defer datagram.deinit(self.allocator);
            try accepted.sendDatagramWithTimeout(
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

    const limits: netz.webtransport.runtime.Limits = .{ .http3 = .{ .quic = .{
        .max_datagram_size = 4096,
        .max_frames_per_datagram = 8,
    } } };
    const original_dcid = [_]u8{ 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
    const client_cid = [_]u8{ 0x79, 0x7a, 0x7b, 0x7c };
    const h3_options = try netz.webtransport.runtime.connect_configuration.client(
        .{ .handshake = .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0x7d} ** 32,
            .x25519_secret_key = [_]u8{0x7e} ** 32,
        } },
        limits,
    );
    var h3 = try netz.http3.runtime.HandshakeClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        limits.http3,
        h3_options,
    );
    var h3_owned = true;
    defer if (h3_owned) h3.deinit();

    var attempt = try netz.webtransport.runtime.HandshakeClientSession
        .connectSessionAttemptWithTimeout(
        &h3,
        .{
            .authority = "localhost",
            .path = "/denied",
            .limits = limits,
        },
        .fromSeconds(5),
    );
    var attempt_owned = true;
    defer if (attempt_owned) attempt.deinit();
    if (attempt.accepted()) return error.UnexpectedAccept;
    if (attempt.status() != 403) return error.UnexpectedStatus;
    if (!std.mem.eql(u8, attempt.body(), "denied by policy")) {
        return error.UnexpectedBody;
    }
    var saw_policy = false;
    for (attempt.headers()) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "x-policy")) {
            saw_policy = true;
            if (!std.mem.eql(u8, header.value, "denied")) {
                return error.UnexpectedPolicyHeader;
            }
        }
    }
    if (!saw_policy) return error.MissingPolicyHeader;
    if (attempt.trailers().len != 1 or
        !std.mem.eql(u8, attempt.trailers()[0].name, "x-final") or
        !std.mem.eql(u8, attempt.trailers()[0].value, "true"))
    {
        return error.UnexpectedTrailers;
    }
    // A complete rejection restores the caller-owned HTTP/3 client.
    attempt.deinit();
    attempt_owned = false;

    var allowed = try netz.webtransport.runtime.HandshakeClientSession
        .connectSessionAttemptWithTimeout(
        &h3,
        .{
            .authority = "localhost",
            .path = "/allowed",
            .limits = limits,
        },
        .fromSeconds(5),
    );
    var allowed_owned = true;
    defer if (allowed_owned) allowed.deinit();
    var session = try allowed.requireAccepted();
    allowed_owned = false;
    h3_owned = false;
    defer session.deinit();
    try session.sendDatagramWithTimeout("after rejection", .fromSeconds(5));
    var datagram = try session.receiveDatagramWithTimeout(.fromSeconds(5));
    defer datagram.deinit(allocator);
    if (!std.mem.eql(u8, datagram.datagram.payload, "after rejection")) {
        return error.UnexpectedDatagram;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebTransport rejection ok: rejected /denied, accepted /allowed, echoed \"after rejection\"\n",
        .{},
    );
}
