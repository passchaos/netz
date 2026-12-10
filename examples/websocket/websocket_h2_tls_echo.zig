//! WebSocket over HTTP/2 (RFC 8441) on TLS.
//!
//! This is the production shape of RFC 8441: one TLS/h2 connection with ALPN
//! `h2`, the extended CONNECT carrying `:protocol = websocket`, and every
//! WebSocket multiplexed as an independent stream. The cleartext variant is
//! `run-websocket-h2-echo`; the server pins the deterministic test identity so
//! the example needs no files.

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

    const limits: netz.http2.runtime.Limits = .{
        .enable_connect_protocol = true,
        .max_body_bytes = 4096,
    };
    var server = try netz.http2.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
            },
            .protocol_policy = .tls13_only,
            .limits = limits,
        },
    );
    defer server.deinit();
    std.debug.print(
        "RFC 8441 TLS server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http2.runtime.TlsServer,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var parent = try self.server.accept();
            defer parent.close();
            var connection = try netz.websocket.runtime.H2Server.accept(
                self.server.allocator,
                &parent,
                .{ .protocols = &.{"echo.v1"} },
            );
            defer connection.close();
            const selected = connection.selectedProtocol() orelse
                return error.MissingSubprotocol;
            if (!std.mem.eql(u8, selected, "echo.v1")) {
                return error.UnexpectedSubprotocol;
            }
            var message = try connection.receiveMessage();
            defer message.deinit(self.server.allocator);
            std.debug.print(
                "RFC 8441 TLS server received: {s}\n",
                .{message.payload},
            );
            try connection.sendText(message.payload);
        }
    };
    var task = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var parent = try netz.http2.runtime.Client.connectTlsHost(
        allocator,
        io,
        "localhost",
        server.address().ip4.port,
        limits,
        .{
            .server_verifier = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .protocol_policy = .tls13_only,
        },
    );
    defer parent.close();
    var connection = try netz.websocket.runtime.H2Client.open(
        allocator,
        &parent,
        .{
            .authority = "localhost",
            .path = "/echo",
            .protocols = &.{"echo.v1"},
        },
    );
    defer connection.close();
    const selected = connection.selectedProtocol() orelse
        return error.MissingSubprotocol;
    if (!std.mem.eql(u8, selected, "echo.v1")) {
        return error.UnexpectedSubprotocol;
    }
    const alpn = parent.negotiatedAlpn() orelse return error.MissingAlpn;
    if (!std.mem.eql(u8, alpn, "h2")) return error.UnexpectedAlpn;

    try connection.sendText("hello over RFC 8441 TLS");
    var reply = try connection.receiveMessage();
    defer reply.deinit(allocator);
    std.debug.print("RFC 8441 TLS client received: {s}\n", .{reply.payload});

    server_task.await(io);
    if (task.err) |err| return err;
}
