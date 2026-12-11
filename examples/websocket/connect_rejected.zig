//! WebSocket over HTTP/1.1 handshake rejection.
//!
//! The server validates the Upgrade request, applies a policy, and rejects it
//! with a final non-101 response body. `connectAttemptWithTimeout` preserves
//! that response so the client can inspect `status()`/`body()` instead of
//! treating the rejection as a generic `InvalidResponse`. The rejected
//! attempt owns and closes the transport; `deinit` releases the response.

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
        .{ .max_head_bytes = 4096, .max_frame_bytes = 4096, .max_message_bytes = 4096 },
    );
    defer server.deinit();
    std.debug.print(
        "WebSocket rejection server listening on ws://127.0.0.1:{d}\n",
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
            var pending = try self.server.receiveUpgradeRequestWithTimeout(
                .{},
                .fromSeconds(5),
            );
            errdefer pending.deinit();
            std.debug.print(
                "server received Upgrade target={s}\n",
                .{pending.target()},
            );
            // A successful rejection sends the final response and consumes
            // the pending upgrade; the request never becomes a connection.
            try pending.reject(403, "Forbidden", &.{.{
                .name = "x-policy",
                .value = "denied",
            }}, "denied by policy");
        }
    };
    var server_state = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var attempt = try netz.websocket.runtime.Client.connectAttemptWithTimeout(
        allocator,
        io,
        server.address(),
        .{
            .host = "localhost",
            .target = "/denied",
            .protocols = &.{"echo.v1"},
        },
        .fromSeconds(5),
    );
    defer attempt.deinit();
    if (attempt.accepted()) return error.UnexpectedAccept;
    if (attempt.status() != 403) return error.UnexpectedStatus;
    if (!std.mem.eql(u8, attempt.body(), "denied by policy")) {
        return error.UnexpectedBody;
    }
    var saw_policy = false;
    for (attempt.headers()) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "x-policy")) {
            saw_policy = true;
            if (!std.mem.eql(u8, header.value, "denied")) {
                return error.UnexpectedPolicyHeader;
            }
        }
    }
    if (!saw_policy) return error.MissingPolicyHeader;

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebSocket rejection ok: status={d} headers={d} body=\"{s}\"\n",
        .{ attempt.status(), attempt.headers().len, attempt.body() },
    );
}
