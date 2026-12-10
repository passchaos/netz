//! Duplex streaming over cleartext HTTP/2 (prior knowledge).
//!
//! The same unified `RequestHandle` shape used by the HTTP/1 and HTTP/3 duplex
//! examples drives an h2c connection here. The server aggregates the request
//! body, then returns a response with trailers.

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
            runFallible(shared.server) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(server_ptr: *netz.http2.runtime.Server) !void {
            var connection = try server_ptr.accept();
            defer connection.close();
            var request = try connection.readRequest();
            defer request.deinit(server_ptr.allocator);
            if (!std.mem.eql(u8, request.body, "hello netz")) {
                return error.UnexpectedBody;
            }
            try connection.writeResponse(request.stream_id, .{
                .headers = &.{.{
                    .name = "content-type",
                    .value = "text/plain",
                }},
                .body = "streamed-response",
                .trailers = &.{.{
                    .name = "x-checksum",
                    .value = "1",
                }},
                .request_method = request.method,
            });
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http.Client.init(allocator, io, .{
        .cleartext_protocol = .http2_prior_knowledge,
    });
    defer client.deinit();

    const uri = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/upload",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri);
    var connection = try client.connectUri(uri);
    defer connection.close();

    var body_reader = std.Io.Reader.fixed("netz");
    var handle = try connection.startRequest("/upload", .{
        .method = "POST",
        .headers = &.{.{ .name = "te", .value = "trailers" }},
        .body_length = .unknown,
    });
    defer handle.deinit();

    try handle.writeBody("hello ");
    try handle.writeBodyFromReader(&body_reader);
    try handle.finishBody();

    var sink = PrintSink{};
    const head = try handle.readResponse(sink.sink());
    if (head.protocol != .http2) return error.UnexpectedProtocol;
    if (head.status != 200 or sink.body_bytes != "streamed-response".len) {
        return error.UnexpectedResponse;
    }
    if (sink.trailer_count != 1) return error.MissingTrailers;

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/2 duplex ok: protocol={t} status={d} body_bytes={d} " ++
            "trailers={d}\n",
        .{ head.protocol, head.status, sink.body_bytes, sink.trailer_count },
    );
}

const PrintSink = struct {
    body_bytes: usize = 0,
    trailer_count: usize = 0,

    fn sink(self: *PrintSink) netz.http.ResponseSink {
        return .{
            .context = self,
            .begin = begin,
            .data = data,
            .end = end,
        };
    }

    fn begin(_: *anyopaque, head: netz.http.ResponseHead) !void {
        if (head.status != 200) return error.UnexpectedStatus;
    }

    fn data(context: *anyopaque, bytes: []const u8) !void {
        const self: *PrintSink = @ptrCast(@alignCast(context));
        self.body_bytes += bytes.len;
    }

    fn end(
        context: *anyopaque,
        trailers: []const netz.http.DuplexHeader,
    ) !void {
        const self: *PrintSink = @ptrCast(@alignCast(context));
        self.trailer_count = trailers.len;
        for (trailers) |trailer| {
            if (!std.mem.eql(u8, trailer.name, "x-checksum") or
                !std.mem.eql(u8, trailer.value, "1"))
            {
                return error.UnexpectedTrailer;
            }
        }
    }
};
