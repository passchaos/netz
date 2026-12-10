//! WebSocket over HTTP/2: automatic close reply with `receiveFrameAuto`.
//!
//! H1/H2 distinguish `receiveFrame` (returns control frames for a manual
//! reply) from `receiveFrameAuto` (services the Pong/Close reply itself). This
//! example uses the auto form on the server: the received close payload is
//! echoed automatically, and both sides verify `closeSent()`/`closeReceived()`.
//!
//! The manual variant is `run-websocket-close`; the HTTP/3 drain variant is
//! `run-websocket-h3-close-drain`.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .enable_connect_protocol = true,
            .max_body_bytes = 4096,
        },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.http2.runtime.Server,
        allocator: std.mem.Allocator,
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
                self.allocator,
                &parent,
                .{ .protocols = &.{"echo.v1"} },
            );
            defer connection.close();

            var message = try connection.receiveMessage();
            defer message.deinit(self.allocator);
            try connection.sendText(message.payload);

            // The auto form sends the close reply for us and returns the
            // received close frame.
            var frame = try connection.receiveFrameAutoWithTimeout(
                .fromSeconds(5),
            );
            defer frame.deinit(self.allocator);
            if (frame.header.opcode != .close) return error.InvalidFrame;
            if (!connection.closeReceived()) return error.MissingCloseReceived;
            if (!connection.closeSent()) return error.MissingCloseSent;
            const parsed = (try netz.websocket.parseClosePayload(
                frame.payload,
            )) orelse return error.MissingClosePayload;
            if (parsed.code != .normal_closure or
                !std.mem.eql(u8, parsed.reason, "client done"))
            {
                return error.UnexpectedClose;
            }
        }
    };
    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var parent = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{
            .enable_connect_protocol = true,
            .max_body_bytes = 4096,
        },
    );
    defer parent.close();
    var connection = try netz.websocket.runtime.H2Client.open(
        allocator,
        &parent,
        .{
            .authority = "localhost",
            .path = "/close",
            .protocols = &.{"echo.v1"},
        },
    );
    defer connection.close();

    try connection.sendText("close auto");
    var echo = try connection.receiveMessage();
    defer echo.deinit(allocator);
    if (!std.mem.eql(u8, echo.payload, "close auto")) {
        return error.EchoMismatch;
    }

    try connection.sendClose(.normal_closure, "client done");
    if (!connection.closeSent()) return error.MissingCloseSent;

    var reply = try connection.receiveFrameWithTimeout(.fromSeconds(5));
    defer reply.deinit(allocator);
    if (reply.header.opcode != .close) return error.InvalidFrame;
    if (!connection.closeReceived()) return error.MissingCloseReceived;
    const parsed = (try netz.websocket.parseClosePayload(
        reply.payload,
    )) orelse return error.MissingClosePayload;
    if (parsed.code != .normal_closure or
        !std.mem.eql(u8, parsed.reason, "client done"))
    {
        return error.UnexpectedClose;
    }

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket H2 auto close ok: echoed reason=\"{s}\", code={t}\n",
        .{ parsed.reason, parsed.code },
    );
}
