//! Incremental HTTP/2 request bodies in both directions.
//!
//! The client writes the request body in pieces and finishes with trailers;
//! the server consumes each DATA chunk through `readRequestStreaming` and then
//! answers with a buffered response.

const std = @import("std");
const netz = @import("netz");

const first = "hello ";
const second = "streaming h2";
const expected_len = first.len + second.len;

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
        bytes: usize = 0,
        calls: usize = 0,
        trailers: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn consume(shared: *@This(), data: []const u8) !void {
            shared.bytes += data.len;
            shared.calls += 1;
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();
            var request = try connection.readRequestStreaming(
                shared,
                consume,
            );
            defer request.deinit(shared.server.allocator);
            if (request.body_bytes != expected_len) {
                return error.UnexpectedBodyLength;
            }
            if (request.trailers.len != 1 or
                !std.mem.eql(u8, request.trailers[0].value, "complete"))
            {
                return error.MissingTrailers;
            }
            shared.trailers = request.trailers.len;
            try connection.writeResponse(request.stream_id, .{
                .body = "accepted",
                .request_method = request.method,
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
        .{ .max_frame_payload = 4096, .max_body_bytes = 4096 },
    );
    defer client.close();

    var writer = try client.startRequest(.{
        .method = "POST",
        .path = "/stream-upload",
        .authority = "localhost",
        .body_length = expected_len,
    });
    defer writer.deinit();
    try writer.write(first);
    try writer.write(second);
    try writer.finishTrailers(&.{.{
        .name = "x-upload-state",
        .value = "complete",
    }});

    var response = try writer.readResponse();
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.body, "accepted")) {
        return error.UnexpectedResponse;
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.bytes != expected_len or shared.calls < 2) {
        return error.UnexpectedChunking;
    }
    std.debug.print(
        "HTTP/2 streaming ok: bytes={d} chunks={d} trailers={d} " ++
            "response=accepted\n",
        .{ shared.bytes, shared.calls, shared.trailers },
    );
}
