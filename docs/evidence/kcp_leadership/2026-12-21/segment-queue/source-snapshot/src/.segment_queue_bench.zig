const std = @import("std");
const Queue = @import("kcp/segment_queue.zig").Queue;
const Segment = struct { payload: [5]u64 = @splat(0x6172637061636b65), sequence: u64 };
const width = 256;
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.InvalidArguments;
    const operations = try std.fmt.parseInt(u64, args[2], 10);
    const old = std.mem.eql(u8, args[1], "list");
    const allocator = std.heap.c_allocator;
    var checksum: u64 = 0;
    const started = std.Io.Clock.awake.now(init.io).nanoseconds;
    if (old) {
        var queue: std.ArrayList(Segment) = .empty;
        defer queue.deinit(allocator);
        try queue.ensureTotalCapacity(allocator, 512);
        for (0..width) |i| queue.appendAssumeCapacity(.{ .sequence = i });
        var i: u64 = 0;
        while (i < operations) : (i += 1) {
            checksum +%= queue.items[0].sequence;
            std.mem.doNotOptimizeAway(queue.items[0]);
            @memmove(queue.items[0 .. queue.items.len - 1], queue.items[1..]);
            queue.items.len -= 1;
            queue.appendAssumeCapacity(.{ .sequence = width + i });
        }
    } else {
        var queue: Queue(Segment) = .empty;
        defer queue.deinit(allocator);
        try queue.ensureTotalCapacity(allocator, 512);
        for (0..width) |i| queue.appendAssumeCapacity(.{ .sequence = i });
        var i: u64 = 0;
        while (i < operations) : (i += 1) {
            checksum +%= queue.items[0].sequence;
            std.mem.doNotOptimizeAway(queue.items[0]);
            queue.removePrefix(1);
            try queue.append(allocator, .{ .sequence = width + i });
        }
    }
    const elapsed = std.Io.Clock.awake.now(init.io).nanoseconds - started;
    if (checksum != operations * (operations - 1) / 2) return error.WrongChecksum;
    std.debug.print("{{\"version\":\"{s}\",\"operations\":{d},\"width\":{d},\"element_bytes\":{d},\"elapsed_ns\":{d},\"checksum\":{d}}}\n", .{ args[1], operations, width, @sizeOf(Segment), elapsed, checksum });
}
