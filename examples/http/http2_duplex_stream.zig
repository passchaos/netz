//! True HTTP/2 duplex: request and response halves progress independently.
//!
//! The client opens a duplex stream, sends the first request chunk and reads
//! the first response chunk before finishing the upload. The server answers
//! each request chunk with `writeResponse` and finishes with trailers.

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

    const Shared = struct {
        server: *netz.http2.runtime.Server,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            var stream = try connection.acceptDuplexRequest();
            defer stream.deinit();
            try stream.startResponse(.{
                .headers = &.{.{
                    .name = "content-type",
                    .value = "text/plain",
                }},
                .request_method = stream.method,
            });
            _ = try stream.writeResponse("ack: one");

            var first = try stream.readRequestEvent();
            defer first.deinit(shared.server.allocator);
            if (first != .data or
                !std.mem.eql(u8, first.data.data, "one"))
            {
                return error.UnexpectedRequestChunk;
            }

            _ = try stream.writeResponse("ack: two");
            var second = try stream.readRequestEvent();
            defer second.deinit(shared.server.allocator);
            if (second != .data or
                !std.mem.eql(u8, second.data.data, "two"))
            {
                return error.UnexpectedRequestChunk;
            }
            if (!stream.requestFinished()) {
                var finished = try stream.readRequestEvent();
                defer finished.deinit(shared.server.allocator);
                if (finished != .finished) {
                    return error.UnexpectedRequestEvent;
                }
            }
            try stream.finishResponseTrailers(&.{.{
                .name = "x-duplex",
                .value = "done",
            }});
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var connection = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer connection.close();
    var writer = try connection.startRequest(.{
        .path = "/duplex",
        .authority = "localhost",
    });
    defer writer.deinit();
    var stream = try writer.beginDuplex();
    defer stream.deinit();

    const first_write = try stream.write("one");
    if (first_write.written != "one".len) return error.ShortWrite;

    var head = try stream.readResponseEvent();
    defer head.deinit(allocator);
    if (head != .head or head.head.status != 200) {
        return error.UnexpectedResponseHead;
    }
    var first_response = try stream.readResponseEvent();
    defer first_response.deinit(allocator);
    if (first_response != .data or
        !std.mem.eql(u8, first_response.data.data, "ack: one"))
    {
        return error.UnexpectedResponseChunk;
    }

    const second_write = try stream.finishRequestParts("two", "");
    if (second_write.written != "two".len) return error.ShortWrite;

    var second_response = try stream.readResponseEvent();
    defer second_response.deinit(allocator);
    if (second_response != .data or
        !std.mem.eql(u8, second_response.data.data, "ack: two"))
    {
        return error.UnexpectedResponseChunk;
    }
    var trailers = try stream.readResponseEvent();
    defer trailers.deinit(allocator);
    if (trailers != .trailers or trailers.trailers.len != 1) {
        return error.MissingTrailers;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/2 duplex stream ok: request chunks=2 response chunks=2 " ++
            "trailers=1\n",
        .{},
    );
}
