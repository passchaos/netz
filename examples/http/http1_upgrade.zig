//! HTTP/1.1 generic Upgrade to a raw byte protocol.
//!
//! The client sends `Connection: Upgrade` / `Upgrade: netz-echo`; the server
//! validates the request, writes 101, and hands the same transport to a
//! `Tunnel`. The byte stream is no longer HTTP after the handshake.

const std = @import("std");
const netz = @import("netz");

const protocol = "netz-echo";
const message = "hello upgraded protocol";

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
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
            var tunnel = try connection.acceptUpgrade(
                request.request,
                protocol,
                &.{},
            );

            var received: [message.len]u8 = undefined;
            var filled: usize = 0;
            while (filled < received.len) {
                const n = try tunnel.readWithTimeout(
                    received[filled..],
                    .fromSeconds(2),
                );
                if (n == 0) return error.ConnectionClosed;
                filled += n;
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
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer client.close();

    var tunnel = try client.openUpgradeWithTimeout(
        "/upgrade",
        "localhost",
        protocol,
        &.{},
        .fromSeconds(2),
    );
    try tunnel.write(message);

    var echoed: [message.len]u8 = undefined;
    var filled: usize = 0;
    while (filled < echoed.len) {
        const n = try tunnel.readWithTimeout(
            echoed[filled..],
            .fromSeconds(2),
        );
        if (n == 0) return error.ConnectionClosed;
        filled += n;
    }
    if (!std.mem.eql(u8, &echoed, message)) {
        return error.UnexpectedPayload;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/1 Upgrade ok: protocol={s} bytes={d} echoed over the tunnel\n",
        .{ protocol, message.len },
    );
}
