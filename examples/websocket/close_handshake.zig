//! WebSocket close handshake with code and reason metadata.
//!
//! The client sends a close frame and waits for the peer's reply instead of
//! dropping the socket. Both sides verify `closeSent()`/`closeReceived()` and
//! parse the wire close payload. RFC 6455 allows the reply to carry its own
//! code and reason, which is why the server answers with a distinct reason.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.websocket.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .max_head_bytes = 4096,
            .max_frame_bytes = 4096,
            .max_message_bytes = 4096,
        },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.websocket.runtime.Server,
        received: ?netz.websocket.CloseCode = null,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept(.{});
            defer connection.close();

            var message = try connection.receiveMessage();
            defer message.deinit(self.server.http.allocator);
            try connection.sendText(message.payload);

            var frame = try connection.receiveFrame();
            defer frame.deinit(self.server.http.allocator);
            if (frame.header.opcode != .close) return error.InvalidFrame;
            if (!connection.closeReceived()) return error.MissingCloseReceived;
            const parsed = (try netz.websocket.parseClosePayload(
                frame.payload,
            )) orelse return error.MissingClosePayload;
            if (parsed.code != .normal_closure or
                !std.mem.eql(u8, parsed.reason, "client done"))
            {
                return error.UnexpectedClose;
            }
            self.received = parsed.code;

            try connection.sendClose(.normal_closure, "server done");
            if (!connection.closeSent()) return error.MissingCloseSent;
        }
    };
    var task = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    const uri = try std.fmt.allocPrint(
        allocator,
        "ws://127.0.0.1:{d}/close",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri);

    var client = try netz.websocket.runtime.Client.connectUri(
        allocator,
        io,
        uri,
        .{ .limits = .{
            .max_head_bytes = 4096,
            .max_frame_bytes = 4096,
            .max_message_bytes = 4096,
        } },
    );
    defer client.close();

    try client.sendText("close handshake");
    var echo = try client.receiveMessage();
    defer echo.deinit(allocator);
    if (!std.mem.eql(u8, echo.payload, "close handshake")) {
        return error.EchoMismatch;
    }

    try client.sendClose(.normal_closure, "client done");
    if (!client.closeSent()) return error.MissingCloseSent;

    var reply = try client.receiveFrame();
    defer reply.deinit(allocator);
    if (reply.header.opcode != .close) return error.InvalidFrame;
    if (!client.closeReceived()) return error.MissingCloseReceived;
    const parsed = (try netz.websocket.parseClosePayload(
        reply.payload,
    )) orelse return error.MissingClosePayload;
    if (parsed.code != .normal_closure or
        !std.mem.eql(u8, parsed.reason, "server done"))
    {
        return error.UnexpectedClose;
    }

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket close ok: sent=\"client done\", received=\"{s}\", code={t}\n",
        .{ parsed.reason, parsed.code },
    );
}
