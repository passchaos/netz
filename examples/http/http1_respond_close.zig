//! Answer a failed request read with a final status.
//!
//! An over-limit request head leaves the exchange unusable, so
//! `writeResponse` refuses. `Connection.respondAndClose` still delivers a 431
//! with `Connection: close`, drains pending input and closes the socket.

const std = @import("std");
const netz = @import("netz");

const oversized_head =
    "GET /" ++ ("x" ** 400) ++ " HTTP/1.1\r\nHost: localhost\r\n\r\n";

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 256, .max_body_bytes = 0 },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http1.runtime.Server,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            var owned = true;
            defer if (owned) connection.close();

            var request = connection.readRequest(.{}) catch |err| switch (err) {
                error.HeadersTooLarge => {
                    // `respondAndClose` retires and invalidates the connection.
                    owned = false;
                    try connection.respondAndClose(.{
                        .status = 431,
                        .reason = "Request Header Fields Too Large",
                        .headers = &.{.{
                            .name = "content-type",
                            .value = "text/plain",
                        }},
                        .body = "request head too large",
                    }, .fromNow(shared.server.io, .{
                        .raw = .fromSeconds(2),
                        .clock = .awake,
                    }));
                    return;
                },
                else => return err,
            };
            request.deinit(shared.server.allocator);
            return error.UnexpectedRequest;
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var stream = try server.address().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, oversized_head);

    var received: [2048]u8 = undefined;
    var received_len: usize = 0;
    while (received_len < received.len) {
        const count = try readSome(io, stream, received[received_len..]);
        if (count == 0) break;
        received_len += count;
    }
    server_task.await(io);
    if (shared.err) |err| return err;

    const text = received[0..received_len];
    if (std.mem.indexOf(u8, text, "HTTP/1.1 431") == null) {
        return error.MissingStatus;
    }
    if (std.mem.indexOf(u8, text, "close") == null) {
        return error.MissingConnectionClose;
    }
    std.debug.print(
        "HTTP/1 respond-close ok: status=431 after an oversized request head\n",
        .{},
    );
}

fn readSome(
    io: std.Io,
    stream: std.Io.net.Stream,
    buffer: []u8,
) std.Io.net.Stream.Reader.Error!usize {
    var buffers = [_][]u8{buffer};
    return io.vtable.netRead(
        io.userdata,
        stream.socket.handle,
        &buffers,
    );
}

fn writeAll(
    io: std.Io,
    stream: std.Io.net.Stream,
    bytes: []const u8,
) std.Io.net.Stream.Writer.Error!void {
    var written: usize = 0;
    while (written < bytes.len) {
        const count = try io.vtable.netWrite(
            io.userdata,
            stream.socket.handle,
            bytes[written..],
            &.{""},
            0,
        );
        if (count == 0) return error.SocketUnconnected;
        written += count;
    }
}
