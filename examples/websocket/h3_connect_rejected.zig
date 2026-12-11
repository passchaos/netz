//! WebSocket over HTTP/3 (RFC 9220) handshake rejection.
//!
//! The server validates the Extended CONNECT, applies a policy, and rejects it
//! with a non-2xx response body. `connectAttemptWithTimeout` preserves that
//! response so the client can inspect `status()`/`body()` instead of treating
//! the rejection as a generic `InvalidResponse`. The server presents the
//! deterministic test identity and the client pins it.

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

    const server_cid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4 };
    var server = try netz.websocket.runtime.H3Server.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
            .random = [_]u8{0xa5} ** 32,
            .x25519_secret_key = [_]u8{0xa6} ** 32,
            .max_crypto_buffer = 64 * 1024,
        } },
    );
    defer server.deinit();
    std.debug.print(
        "WebSocket H3 rejection server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.websocket.runtime.H3Server,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var pending = try self.server.receiveUpgradeRequestWithTimeout(
                .{},
                .fromSeconds(5),
            );
            errdefer pending.deinit();
            std.debug.print(
                "server received CONNECT target={s}\n",
                .{pending.target()},
            );
            // A successful rejection sends the final response and consumes
            // the pending upgrade, including the HTTP/3 session it owns.
            try pending.rejectWithBody(
                403,
                &.{.{ .name = "x-policy", .value = "denied" }},
                "denied by policy",
                &.{.{ .name = "x-final", .value = "true" }},
            );
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8 };
    const client_cid = [_]u8{ 0xb9, 0xba, 0xbb, 0xbc };
    var attempt = try netz.websocket.runtime.H3Client
        .connectAttemptWithTimeout(
        allocator,
        io,
        .{ .ip4 = .unspecified(0) },
        server.address(),
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{ .handshake = .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0xbd} ** 32,
            .x25519_secret_key = [_]u8{0xbe} ** 32,
            .max_crypto_buffer = 64 * 1024,
        } },
        .{
            .authority = "localhost",
            .path = "/denied",
            .protocols = &.{"echo.v1"},
        },
        .fromSeconds(5),
    );
    defer attempt.deinit();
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

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebSocket H3 rejection ok: status={d} headers={d} body=\"{s}\"\n",
        .{ attempt.status(), attempt.headers().len, attempt.body() },
    );
}
