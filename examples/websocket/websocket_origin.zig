//! WebSocket Origin allowlist admission.
//!
//! The server enforces an exact `allowed_origins` list before the 101
//! response: a cross-origin Upgrade fails with `error.InvalidOrigin` and the
//! transport is closed, while the allowlisted Origin is accepted and echoed.
//! Both clients use the same `.origin` field, so the policy is the only
//! difference.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const limits: netz.websocket.runtime.Limits = .{
        .max_head_bytes = 4096,
        .max_frame_bytes = 4096,
        .max_message_bytes = 4096,
    };
    var server = try netz.websocket.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
    );
    defer server.deinit();
    std.debug.print(
        "WebSocket origin server listening on ws://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.websocket.runtime.Server,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            // First request: the cross-origin Upgrade is rejected before any
            // response, so the transport closes without a 101.
            const denied = self.server.receiveUpgradeRequest(.{
                .allowed_origins = &.{"https://app.example"},
            });
            if (denied) |pending_value| {
                var pending = pending_value;
                pending.deinit();
                return error.ExpectedOriginRejection;
            } else |err| switch (err) {
                error.InvalidOrigin => {},
                else => return err,
            }
            std.debug.print(
                "server rejected the cross-origin Upgrade\n",
                .{},
            );

            // Second request: the allowlisted Origin is admitted.
            var pending = try self.server.receiveUpgradeRequest(.{
                .allowed_origins = &.{"https://app.example"},
            });
            errdefer pending.deinit();
            var connection = try pending.accept();
            defer connection.close();
            var message = try connection.receiveMessage();
            defer message.deinit(self.server.http.allocator);
            try connection.sendText(message.payload);
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    // A different Origin is rejected before the handshake completes.
    if (netz.websocket.runtime.Client.connect(allocator, io, server.address(), .{
        .host = "localhost",
        .target = "/origin",
        .origin = "https://evil.example",
        .limits = limits,
    })) |client_value| {
        var denied = client_value;
        denied.close();
        return error.ExpectedOriginRejection;
    } else |_| {}
    std.debug.print("client observed the origin rejection\n", .{});

    var client = try netz.websocket.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{
            .host = "localhost",
            .target = "/origin",
            .origin = "https://app.example",
            .limits = limits,
        },
    );
    defer client.close();
    try client.sendText("same-origin");
    var reply = try client.receiveMessage();
    defer reply.deinit(allocator);
    if (!std.mem.eql(u8, reply.payload, "same-origin")) {
        return error.UnexpectedPayload;
    }
    try client.sendClose(.normal_closure, "bye");

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebSocket origin ok: rejected evil.example, accepted app.example, echo=\"{s}\"\n",
        .{reply.payload},
    );
}
