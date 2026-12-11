//! WebSocket over HTTP/2 (RFC 8441) handshake rejection.
//!
//! The server validates the Extended CONNECT, applies a policy, and rejects
//! the stream with a non-2xx response body. `openAttemptWithTimeout` preserves
//! that response so the client can inspect `status()`/`body()`, and the parent
//! HTTP/2 connection stays usable for an ordinary request afterwards.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const limits: netz.http2.runtime.Limits = .{
        .enable_connect_protocol = true,
        .max_body_bytes = 4096,
    };
    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
    );
    defer server.deinit();
    std.debug.print(
        "WebSocket H2 rejection server listening on http://127.0.0.1:{d}\n",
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
            var parent = try self.server.accept();
            defer parent.close();

            var pending = try netz.websocket.runtime.H2Server
                .receiveUpgradeRequestWithTimeout(
                self.allocator,
                &parent,
                .{},
                .fromSeconds(5),
            );
            errdefer pending.deinit();
            std.debug.print(
                "server received extended CONNECT target={s}\n",
                .{pending.target()},
            );
            // A successful rejection resets only this CONNECT stream; the
            // parent connection remains usable for ordinary requests.
            try pending.rejectWithBody(
                403,
                &.{.{ .name = "x-policy", .value = "denied" }},
                "denied by policy",
                &.{.{ .name = "x-final", .value = "true" }},
            );

            var request = try parent.readRequestWithTimeout(.fromSeconds(5));
            defer request.deinit(self.allocator);
            try parent.writeResponse(request.stream_id, .{
                .status = 200,
                .body = "after rejection",
            });
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var parent = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        limits,
    );
    defer parent.close();
    var attempt = try netz.websocket.runtime.H2Client.openAttemptWithTimeout(
        allocator,
        &parent,
        .{
            .authority = "localhost",
            .path = "/denied",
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
    if (attempt.trailers().len != 1 or
        !std.mem.eql(u8, attempt.trailers()[0].name, "x-final") or
        !std.mem.eql(u8, attempt.trailers()[0].value, "true"))
    {
        return error.UnexpectedTrailers;
    }
    std.debug.print(
        "client observed rejection status={d} headers={d} body=\"{s}\"\n",
        .{ attempt.status(), attempt.headers().len, attempt.body() },
    );

    var response = try parent.request(.{
        .path = "/after",
        .authority = "localhost",
    });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.body, "after rejection")) {
        return error.UnexpectedReuseBody;
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebSocket H2 rejection ok: rejected, reused parent, body=\"{s}\"\n",
        .{response.body},
    );
}
