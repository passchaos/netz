//! HTTP/1.1 `Expect: 100-continue` with an early final response.
//!
//! The server reads the request head only and answers 417 before the client
//! sends its body. `RequestWriter.waitForContinue` returns the final response
//! instead of `.proceed`, and the writer refuses further body writes or
//! response reads because the exchange already ended.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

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
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();

            // Read only the head; the body must never be sent.
            var read_buffer: [512]u8 = undefined;
            var write_buffer: [256]u8 = undefined;
            var reader = connection.stream.reader(
                shared.server.io,
                &read_buffer,
            );
            var writer = connection.stream.writer(
                shared.server.io,
                &write_buffer,
            );
            var head: [512]u8 = undefined;
            var used: usize = 0;
            while (true) {
                const line = try reader.interface.takeDelimiterInclusive(
                    '\n',
                );
                if (used + line.len > head.len) {
                    return error.HeadersTooLarge;
                }
                @memcpy(head[used..][0..line.len], line);
                used += line.len;
                if (std.mem.endsWith(u8, head[0..used], "\r\n\r\n")) break;
            }
            try writer.interface.writeAll(
                "HTTP/1.1 417 Expectation Failed\r\n" ++
                    "Content-Length: 8\r\nConnection: close\r\n\r\n" ++
                    "rejected",
            );
            try writer.interface.flush();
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
    var writer = try client.startRequest(.{
        .method = .POST,
        .target = "/expect-reject",
        .host = "localhost",
        .headers = &.{.{
            .name = "Expect",
            .value = "100-continue",
        }},
        .body_length = 4,
    });
    defer writer.deinit();
    switch (try writer.waitForContinue()) {
        .proceed => return error.UnexpectedContinue,
        .final_response => |value| {
            var response = value;
            defer response.deinit(allocator);
            if (response.response.status != 417) {
                return error.UnexpectedStatus;
            }
            if (!std.mem.eql(u8, response.response.body, "rejected")) {
                return error.UnexpectedBody;
            }
        },
    }
    if (writer.write("ping")) |_| {
        return error.UnexpectedWrite;
    } else |_| {}
    if (writer.readResponse()) |_| {
        return error.UnexpectedResponse;
    } else |_| {}

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/1.1 early final response ok: 417 before the body, writer retired\n",
        .{},
    );
}
