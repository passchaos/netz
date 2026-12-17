//! Recovery from poisoned storage across every partial size and bounded erasure.
const std = @import("std");
const Encoder = @import("encoder.zig").Encoder;
const Group = @import("group.zig").Group;
const packet = @import("packet.zig");

const Capture = struct {
    bytes: [6][128]u8 = undefined,
    lengths: [6]usize = @splat(0),
    count: usize = 0,
    fn send(context: ?*anyopaque, bytes: []const u8) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        try std.testing.expect(self.count < self.bytes.len);
        @memcpy(self.bytes[self.count][0..bytes.len], bytes);
        self.lengths[self.count] = bytes.len;
        self.count += 1;
    }
};

test "every partial FEC size recovers bounded erasures from poisoned allocation storage" {
    var payloads: [4][64]u8 = undefined;
    var messages: [4][]const u8 = undefined;
    for (&messages, 0..) |*message, index| {
        const length = 3 + index * 17;
        for (payloads[index][0..length], 0..) |*byte, offset| byte.* = @truncate(index * 71 + offset);
        message.* = payloads[index][0..length];
    }
    for (1..5) |real| {
        // FixedBufferAllocator leaves nonzero backing bytes intact. The codec
        // must initialize every byte it reads, including short and virtual data.
        var encoder_memory: [4096]u8 = @splat(0xa5);
        var encoder_allocator = std.heap.FixedBufferAllocator.init(&encoder_memory);
        var capture: Capture = .{};
        var encoder = try Encoder.init(encoder_allocator.allocator(), .{ .data_shards = 4, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.send });
        defer encoder.deinit();
        for (messages[0..real]) |message| try encoder.push(message, 0);
        try encoder.update(5);
        try std.testing.expectEqual(real + 2, capture.count);
        const header = try packet.Header.decode(capture.bytes[0][0..capture.lengths[0]]);
        for (0..(@as(usize, 1) << @intCast(capture.count))) |mask| {
            if (@popCount(mask) > 2) continue;
            var group_memory: [4096]u8 = @splat(0x5a);
            var group_allocator = std.heap.FixedBufferAllocator.init(&group_memory);
            var group = try Group.init(group_allocator.allocator(), header, 66, 0);
            defer group.deinit();
            var index = capture.count;
            while (index > 0) {
                index -= 1;
                if (mask & (@as(usize, 1) << @intCast(index)) != 0) continue;
                const frame = capture.bytes[index][0..capture.lengths[index]];
                const h = try packet.Header.decode(frame);
                try group.store(h, frame[packet.header_size..]);
            }
            try group.recover();
            for (messages[0..real], 0..) |message, i| {
                try std.testing.expect(group.present()[i]);
                try std.testing.expectEqualSlices(u8, message, try packet.dataPayload(group.shardBytes(i)));
            }
        }
    }
}
