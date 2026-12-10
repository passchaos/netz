//! Traditional HTTP/2 CONNECT tunnel.
//!
//! Unlike Extended CONNECT (`:protocol`), a traditional CONNECT opens a
//! header-only stream whose DATA frames become the tunnel byte stream. The
//! server accepts it with `acceptConnectTunnel` and both sides exchange one
//! payload before closing the send direction.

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
            .max_frame_payload = 4096,
            .max_body_bytes = 4096,
        },
    );
    defer server.deinit();
    std.debug.print(
        "HTTP/2 CONNECT tunnel server listening on http://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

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
            var connection = try self.server.accept();
            defer connection.close();

            var request = try connection.readRequest();
            defer request.deinit(self.allocator);
            if (!std.mem.eql(u8, request.method, "CONNECT")) {
                return error.UnexpectedMethod;
            }
            std.debug.print(
                "server accepted CONNECT authority={s}\n",
                .{request.authority orelse "(none)"},
            );
            var tunnel = try connection.acceptConnectTunnel(request, &.{});
            defer tunnel.closeWrite() catch {};

            var incoming = try tunnel.readWithTimeout(.fromSeconds(5));
            defer incoming.deinit(self.allocator);
            std.debug.print(
                "server received tunnel bytes: {s}\n",
                .{incoming.data},
            );
            try tunnel.write(incoming.data, false);
        }
    };
    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var connection = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{
            .max_frame_payload = 4096,
            .max_body_bytes = 4096,
        },
    );
    defer connection.close();

    var response = try connection.openConnectTunnel(.{
        .method = "CONNECT",
        .authority = "localhost:443",
    });
    defer response.deinit(allocator);
    if (response.status != 200) return error.UnexpectedStatus;
    var tunnel = response.tunnel;

    try tunnel.write("hello over h2 CONNECT", false);
    var echoed = try tunnel.readWithTimeout(.fromSeconds(5));
    defer echoed.deinit(allocator);
    if (!std.mem.eql(u8, echoed.data, "hello over h2 CONNECT")) {
        return error.EchoMismatch;
    }
    try tunnel.closeWrite();

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "HTTP/2 CONNECT tunnel ok: echoed \"{s}\"\n",
        .{echoed.data},
    );
}
