//! HTTP/1.1 CONNECT tunnel to a raw byte protocol.
//!
//! The client sends `CONNECT echo.example:443`; the server validates the
//! authority-form target, writes 200 Connection Established, and hands the
//! same transport to a `Tunnel`. Tunneled bytes are not HTTP.

const std = @import("std");
const netz = @import("netz");

const target = "echo.example:443";
const message = "hello connect tunnel";

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 0 },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http1.runtime.Server,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared.server) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(server_ptr: *netz.http1.runtime.Server) !void {
            var connection = try server_ptr.accept();
            defer connection.close();
            var request = try connection.readRequest(.{});
            defer request.deinit(server_ptr.allocator);
            var tunnel = try connection.acceptConnectTunnel(
                request.request,
                &.{},
            );

            var received: [message.len]u8 = undefined;
            var filled: usize = 0;
            while (filled < received.len) {
                const count = try tunnel.readWithTimeout(
                    received[filled..],
                    .fromSeconds(2),
                );
                if (count == 0) return error.ConnectionClosed;
                filled += count;
            }
            try tunnel.write(&received);
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_head_bytes = 4096, .max_body_bytes = 0 },
    );
    defer client.close();

    var tunnel = try client.openConnectTunnelWithTimeout(
        target,
        &.{},
        .fromSeconds(2),
    );
    try tunnel.write(message);

    var echoed: [message.len]u8 = undefined;
    var filled: usize = 0;
    while (filled < echoed.len) {
        const count = try tunnel.readWithTimeout(
            echoed[filled..],
            .fromSeconds(2),
        );
        if (count == 0) return error.ConnectionClosed;
        filled += count;
    }
    if (!std.mem.eql(u8, &echoed, message)) {
        return error.UnexpectedPayload;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/1 CONNECT tunnel ok: target={s} bytes={d} echoed\n",
        .{ target, message.len },
    );
}
