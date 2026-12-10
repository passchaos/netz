//! Multi-connection HTTP/2 serve loop with graceful shutdown.
//!
//! `Server.serveUntil` accepts several h2c connections from one listener and
//! runs the handler for each request. The handler stops the loop after two
//! requests; both clients still receive their responses before the loop exits.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer server.deinit();

    const Context = struct {
        io: std.Io,
        shutdown: *std.Io.Event,
        handled: usize = 0,

        fn handle(
            self: *@This(),
            request: netz.http2.runtime.OwnedRequest,
        ) netz.http2.runtime.Error!netz.http2.runtime.ResponseOptions {
            self.handled += 1;
            if (self.handled == 2) self.shutdown.set(self.io);
            return .{ .status = 200, .body = request.path };
        }
    };

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        shutdown: std.Io.Event = .unset,
        context: Context,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            shared.server.serveUntil(
                Context,
                &shared.context,
                Context.handle,
                2,
                4,
                .{ .shutdown = &shared.shutdown },
            ) catch |err| {
                shared.err = err;
            };
        }
    };

    var shared = Shared{
        .server = &server,
        .context = undefined,
    };
    shared.context = .{ .io = io, .shutdown = &shared.shutdown };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    for ([_][]const u8{ "/one", "/two" }) |path| {
        var client = try netz.http2.runtime.Client.connect(
            allocator,
            io,
            server.address(),
            .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
        );
        defer client.close();
        var response = try client.request(.{
            .path = path,
            .authority = "localhost",
        });
        defer response.deinit(allocator);
        if (!std.mem.eql(u8, response.body, path)) {
            return error.UnexpectedBody;
        }
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.context.handled != 2) return error.UnexpectedHandlerCount;
    std.debug.print(
        "HTTP/2 serveUntil ok: connections=2 requests=2 shutdown=set\n",
        .{},
    );
}
