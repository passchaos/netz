//! WebSocket framing over a caller-supplied byte stream.
//!
//! The client performs the HTTP/1.1 Upgrade itself and hands the resulting
//! `Tunnel` to `websocket.stream_connection.Connection`, which applies RFC
//! 6455 framing without owning a socket or negotiating the handshake. The
//! server uses the normal runtime connection.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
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
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var pending = try self.server.receiveUpgradeRequest(.{});
            var pending_owned = true;
            defer if (pending_owned) pending.deinit();
            var connection = try pending.accept();
            pending_owned = false;
            defer connection.close();

            var message = try connection.receiveMessage();
            defer message.deinit(self.server.http.allocator);
            try connection.sendTextSlices(&.{
                "adapter ",
                message.payload,
            });
            var close = try connection.receiveFrame();
            defer close.deinit(self.server.http.allocator);
            if (close.header.opcode != .close) return error.InvalidFrame;
        }
    };

    var task = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var h1_client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_head_bytes = 4096, .max_body_bytes = 0 },
    );
    defer h1_client.close();

    // Perform the opening handshake with the generic HTTP/1.1 Upgrade path;
    // the RFC 6455 example key is fixed so the transcript is deterministic.
    var tunnel = try h1_client.openUpgradeWithTimeout(
        "/adapter",
        "localhost",
        "websocket",
        &.{
            .{
                .name = "Sec-WebSocket-Key",
                .value = "dGhlIHNhbXBsZSBub25jZQ==",
            },
            .{ .name = "Sec-WebSocket-Version", .value = "13" },
        },
        .fromSeconds(5),
    );

    var adapter = netz.websocket.stream_connection.Connection.init(
        allocator,
        io,
        .{
            .context = &tunnel,
            .read_fn = tunnelRead,
            .write_fn = tunnelWrite,
        },
        .{
            .role = .client,
            .max_message_bytes = 4096,
            .max_frame_bytes = 4096,
        },
    );
    defer adapter.deinit();

    try adapter.sendText("hello");
    var response = try adapter.receiveMessage();
    defer response.deinit(allocator);
    if (response.opcode != .text or
        !std.mem.eql(u8, response.payload, "adapter hello"))
    {
        return error.UnexpectedMessage;
    }
    try adapter.sendClose(.normal_closure, "bye");

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket stream adapter ok: framed over the HTTP/1 Upgrade tunnel\n",
        .{},
    );
}

fn tunnelRead(context: ?*anyopaque, buffer: []u8) anyerror!usize {
    const tunnel: *netz.http1.runtime.Tunnel =
        @ptrCast(@alignCast(context.?));
    return tunnel.readWithTimeout(buffer, .fromSeconds(5));
}

fn tunnelWrite(context: ?*anyopaque, bytes: []const u8) anyerror!void {
    const tunnel: *netz.http1.runtime.Tunnel =
        @ptrCast(@alignCast(context.?));
    return tunnel.write(bytes);
}
