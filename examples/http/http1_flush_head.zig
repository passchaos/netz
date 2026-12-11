//! HTTP/1 deferred-head long polling.
//!
//! The server starts a chunked response, flushes the head with `flushHead()`
//! before writing any body, and only then sends the body. The client reads the
//! same exchange through `readResponseStreamingWithHead`, so the head callback
//! fires before the body callback.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const limits: netz.http1.runtime.Limits = .{
        .max_head_bytes = 4096,
        .max_body_bytes = 4096,
    };
    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
    );
    defer server.deinit();

    const Server = struct {
        server: *netz.http1.runtime.Server,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.accept();
            defer connection.close();
            var request = try connection.readRequest(.{});
            defer request.deinit(self.server.allocator);
            if (!std.mem.eql(u8, request.request.target, "/flush")) {
                return error.UnexpectedTarget;
            }
            var writer = try connection.startResponse(.{
                .status = 200,
                .body_length = null, // chunked
            });
            defer writer.deinit();
            try writer.flushHead();
            try writer.write("body-after-head");
            try writer.finish();
        }
    };

    var server_task_state = Server{ .server = &server };
    var server_task = io.async(Server.run, .{&server_task_state});
    defer server_task.cancel(io);

    var client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        limits,
    );
    defer client.close();
    var request = try client.startRequest(.{
        .method = .GET,
        .target = "/flush",
        .host = "localhost",
    });
    defer request.deinit();
    try request.finish();

    const Context = struct {
        allocator: std.mem.Allocator,
        body: std.ArrayList(u8) = .empty,
        head_status: u16 = 0,

        fn begin(self: *@This(), head: netz.http1.runtime.StreamingResponseHead) !void {
            self.head_status = head.status;
        }

        fn consume(self: *@This(), bytes: []const u8) !void {
            // The head callback must run before any body byte arrives.
            if (self.head_status != 200) return error.HeadBeforeBody;
            try self.body.appendSlice(self.allocator, bytes);
        }
    };

    var context = Context{ .allocator = allocator };
    defer context.body.deinit(allocator);
    var response = try request.readResponseStreamingWithHead(
        &context,
        Context.begin,
        Context.consume,
    );
    defer response.deinit(allocator);
    if (context.head_status != 200) return error.UnexpectedStatus;
    if (!std.mem.eql(u8, context.body.items, "body-after-head")) {
        return error.UnexpectedBody;
    }
    if (response.body_bytes != context.body.items.len) {
        return error.UnexpectedBodySize;
    }

    std.debug.print(
        "HTTP/1 flushHead ok: head={d} body={s}\n",
        .{ context.head_status, context.body.items },
    );

    server_task.await(io);
    if (server_task_state.err) |err| return err;
}
