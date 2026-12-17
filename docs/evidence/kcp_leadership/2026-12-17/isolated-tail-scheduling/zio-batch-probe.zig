//! Probe: single-task Io.Batch waiting on UDP receive plus eventfd activity.
const std = @import("std");
const zio = @import("zio");
const Io = std.Io;
const linux = std.os.linux;
const testing = std.testing;

fn writeEvent(fd: Io.File.Handle) void {
    var value: u64 = 1;
    const rc = linux.write(fd, @ptrCast(&value), 8);
    std.debug.assert(linux.errno(rc) == .SUCCESS);
}

pub fn main(init: std.process.Init) !void {
    _ = init;
    var runtime = try zio.Runtime.init(std.heap.c_allocator, .{ .executors = .exact(1) });
    defer runtime.deinit();
    const io = runtime.io();
    var receiver = try Io.net.IpAddress.bind(&.{ .ip4 = .loopback(0) }, io, .{ .mode = .dgram, .protocol = .udp });
    defer receiver.close(io);
    var sender = try Io.net.IpAddress.bind(&.{ .ip4 = .loopback(0) }, io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);
    const efd_rc = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
    try testing.expectEqual(@as(u32, 0), @intFromEnum(linux.errno(efd_rc)));
    const efd: Io.File.Handle = @intCast(efd_rc);
    defer _ = linux.close(efd);
    const event_file: Io.File = .{ .handle = efd, .flags = .{ .nonblocking = true } };
    var storage: [2]Io.Operation.Storage = undefined;
    var batch = Io.Batch.init(&storage);
    var message: Io.net.IncomingMessage = .init;
    var udp_buf: [64]u8 = undefined;
    var wake_buf: [8]u8 = undefined;
    var wake_slices = [_][]u8{&wake_buf};
    batch.addAt(0, .{ .net_receive = .{ .socket_handle = receiver.handle, .message_buffer = (&message)[0..1], .data_buffer = &udp_buf, .flags = .{} } });
    batch.addAt(1, .{ .file_read_streaming = .{ .file = event_file, .data = &wake_slices } });
    // timeout path
    const short = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(20) });
    const timeout_result = batch.awaitConcurrent(io, .{ .deadline = short });
    std.debug.print("timeout result: {any}\n", .{timeout_result});
    try testing.expectError(error.Timeout, timeout_result);
    // Now send a UDP datagram from another task; batch pending ops still armed.
    const Sender = struct {
        fn run(sock: *Io.net.Socket, io_inner: Io, addr: *const Io.net.IpAddress) anyerror!void {
            try Io.sleep(io_inner, .fromMilliseconds(20), .awake);
            try sock.send(io_inner, addr, "hello");
        }
    };
    var future = try Io.concurrent(io, Sender.run, .{ &sender, io, &receiver.address });
    const long = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try batch.awaitConcurrent(io, .{ .deadline = long });
    try future.await(io);
    var got_packet = false;
    while (batch.next()) |completion| {
        std.debug.print("completion index {} tag {s}\n", .{ completion.index, @tagName(completion.result) });
        if (completion.index == 0) {
            const err, const count = completion.result.net_receive;
            try testing.expect(err == null and count == 1);
            try testing.expectEqualStrings("hello", message.data);
            got_packet = true;
            batch.addAt(0, .{ .net_receive = .{ .socket_handle = receiver.handle, .message_buffer = (&message)[0..1], .data_buffer = &udp_buf, .flags = .{} } });
        }
    }
    try testing.expect(got_packet);
    // eventfd path
    const Waker = struct {
        fn run(fd: Io.File.Handle, io_inner: Io) anyerror!void {
            try Io.sleep(io_inner, .fromMilliseconds(20), .awake);
            writeEvent(fd);
        }
    };
    var wake_future = try Io.concurrent(io, Waker.run, .{ efd, io });
    try batch.awaitConcurrent(io, .{ .deadline = long });
    try wake_future.await(io);
    var got_wake = false;
    while (batch.next()) |completion| {
        std.debug.print("completion2 index {} tag {s}\n", .{ completion.index, @tagName(completion.result) });
        if (completion.index == 1) {
            const n = completion.result.file_read_streaming catch |err| return err;
            std.debug.print("eventfd read {} bytes\n", .{n});
            got_wake = true;
            batch.addAt(1, .{ .file_read_streaming = .{ .file = event_file, .data = &wake_slices } });
        }
    }
    try testing.expect(got_wake);
    // clean cancellation of remaining pending op
    batch.cancel(io);
    std.debug.print("PASS\n", .{});
}
