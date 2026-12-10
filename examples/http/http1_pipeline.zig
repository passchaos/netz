//! HTTP/1.1 pipelining with the batch server API.
//!
//! The client writes three requests in one burst before reading any response.
//! The server parses the whole batch with `readRequestBatchInto` and flushes
//! every response through one `writeResponses` call, avoiding per-response
//! socket writes.

const std = @import("std");
const netz = @import("netz");

const batch_size = 3;
const requests =
    "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n" ++
    "GET /two HTTP/1.1\r\nHost: localhost\r\n\r\n" ++
    "GET /three HTTP/1.1\r\nHost: localhost\r\n\r\n";
const expected_bodies = [_][]const u8{ "/one", "/two", "/three" };

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 0 },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http1.runtime.Server,
        served: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var connection = try shared.server.accept();
            defer connection.close();

            var heads: [batch_size]netz.http1.RequestHead = undefined;
            var headers: [batch_size * 8]netz.http1.Header = undefined;
            var bodies: [batch_size][]const u8 = undefined;
            // The return value is the consumed byte length of the batch.
            const consumed = try connection.readRequestBatchInto(
                &heads,
                &headers,
                &bodies,
                .{ .max_headers = 8 },
            );

            var responses: [batch_size]netz.http1.runtime.ResponseOptions =
                undefined;
            for (&responses, heads, bodies) |*response, head, body| {
                if (body.len != 0) return error.UnexpectedRequestBody;
                response.* = .{
                    .body = head.target,
                    .request_method = head.method,
                };
            }
            try connection.writeResponses(&responses);
            try connection.consumeRequestBatch(consumed);
            shared.served = heads.len;
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var stream = try server.address().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, requests);

    var received: [4096]u8 = undefined;
    var received_len: usize = 0;
    while (received_len < received.len) {
        const count = try readSome(io, stream, received[received_len..]);
        if (count == 0) break;
        received_len += count;
    }
    server_task.await(io);
    if (shared.err) |err| return err;

    const text = received[0..received_len];
    if (std.mem.count(u8, text, "HTTP/1.1 200 OK") != batch_size) {
        return error.UnexpectedStatusCount;
    }
    var cursor: usize = 0;
    for (expected_bodies) |body| {
        const index = std.mem.indexOfPos(u8, text, cursor, body) orelse
            return error.MissingResponseBody;
        cursor = index + body.len;
    }
    std.debug.print(
        "HTTP/1.1 pipeline ok: requests={d} responses={d} order=one,two,three\n",
        .{ shared.served, batch_size },
    );
}

fn readSome(
    io: std.Io,
    stream: std.Io.net.Stream,
    buffer: []u8,
) std.Io.net.Stream.Reader.Error!usize {
    var buffers = [_][]u8{buffer};
    return io.vtable.netRead(
        io.userdata,
        stream.socket.handle,
        &buffers,
    );
}

fn writeAll(
    io: std.Io,
    stream: std.Io.net.Stream,
    bytes: []const u8,
) std.Io.net.Stream.Writer.Error!void {
    var written: usize = 0;
    while (written < bytes.len) {
        const count = try io.vtable.netWrite(
            io.userdata,
            stream.socket.handle,
            bytes[written..],
            &.{""},
            0,
        );
        if (count == 0) return error.SocketUnconnected;
        written += count;
    }
}
