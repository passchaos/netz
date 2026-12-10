//! HTTP/2 RFC 9218 extensible priorities.
//!
//! The client sends a PRIORITY_UPDATE for stream 1 before opening it, then a
//! request whose header carries a different signal. The server observes that
//! the update replaced the header value and retains the raw field value.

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
        .{
            .max_frame_payload = 4096,
            .max_body_bytes = 4096,
            .max_concurrent_streams = 4,
            .no_rfc7540_priorities = true,
        },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        urgency: u3 = 0,
        incremental: bool = false,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            var request = try connection.readRequest();
            defer request.deinit(shared.server.allocator);

            const priority = connection.peerPriority(request.stream_id) orelse
                return error.MissingPriority;
            if (priority.urgency != 1 or !priority.incremental) {
                return error.UnexpectedPriority;
            }
            const field = connection.peerPriorityFieldValue(
                request.stream_id,
            ) orelse return error.MissingPriorityField;
            if (!std.mem.eql(u8, field, "u=1, i")) {
                return error.UnexpectedPriorityField;
            }
            shared.urgency = priority.urgency;
            shared.incremental = priority.incremental;

            try connection.writeResponse(request.stream_id, .{
                .body = "prioritized",
            });
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{
            .max_frame_payload = 4096,
            .max_body_bytes = 4096,
            .no_rfc7540_priorities = true,
        },
    );
    defer client.close();

    // Stream 1 has not opened yet; the update is retained for the request.
    try client.sendPriorityUpdateRaw(1, "u=1, i");
    var response = try client.request(.{
        .path = "/priority",
        .authority = "localhost",
        // The request header signal is overridden by the PRIORITY_UPDATE.
        .priority = .{ .urgency = 4 },
    });
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.body, "prioritized")) {
        return error.UnexpectedBody;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/2 priority ok: urgency={d} incremental={} field=\"u=1, i\"\n",
        .{ shared.urgency, shared.incremental },
    );
}
