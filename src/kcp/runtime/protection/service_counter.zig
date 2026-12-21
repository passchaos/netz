//! Successful FEC output and exact per-group protection in the UDP service test.
const std = @import("std");
const fec = @import("../../fec/mod.zig");
const wire = @import("../../wire.zig");
const Group = struct { id: u32, data_mask: u16 = 0, parity_mask: u8 = 0, real_data: u8 = 0, end: ?u32 = null, delivered: bool = false, control: bool = false };

pub const Counter = struct {
    base: @import("../../session.zig").Output,
    data: usize = 0,
    parity: usize = 0,
    tracking: bool = false,
    groups: [256]Group = undefined,
    group_count: usize = 0,
    first_sequence: u32 = 0,
    mss: usize = 0,
    push_mask: u16 = 0,
    duplicate_pushes: usize = 0,
    duplicate_parity: usize = 0,
    control_packets: usize = 0,

    pub fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        const header = try fec.packet.Header.decode(bytes);
        try self.base.send(self.base.context, bytes);
        if (header.index < header.data) self.data += 1 else self.parity += 1;
        if (!self.tracking) return;
        try std.testing.expectEqual(@as(u8, 10), header.data);
        try std.testing.expectEqual(@as(u8, 3), header.parity);
        const item = try self.findGroup(header.group);
        if (header.index >= header.data) {
            const bit = @as(u8, 1) << @as(u3, @intCast(header.index - header.data));
            if (item.parity_mask & bit != 0) self.duplicate_parity += 1;
            item.parity_mask |= bit;
            if (item.real_data != 0) try std.testing.expectEqual(item.real_data, header.real_data);
            item.real_data = header.real_data;
            return;
        }
        item.data_mask |= @as(u16, 1) << @as(u4, @intCast(header.index));
        const packet = try fec.packet.dataPayload(bytes[fec.packet.header_size..]);
        var offset: usize = 0;
        var pushes: usize = 0;
        while (offset < packet.len) {
            const h = try wire.Header.decode(packet[offset..]);
            try std.testing.expect(h.length <= packet.len - offset - wire.overhead);
            const payload = packet[offset + wire.overhead ..][0..h.length];
            if (h.command == .push) {
                const index = h.sequence -% self.first_sequence;
                try std.testing.expect(index < 10);
                try std.testing.expectEqual(self.mss, payload.len);
                try std.testing.expect(std.mem.allEqual(u8, payload, 0x77));
                const end = h.sequence +% 1;
                if (item.end == null or wire.diff(end, item.end.?) > 0) {
                    item.end = end;
                    item.delivered = false;
                }
                const bit = @as(u16, 1) << @as(u4, @intCast(index));
                if (self.push_mask & bit != 0) self.duplicate_pushes += 1;
                self.push_mask |= bit;
                pushes += 1;
            } else item.control = true;
            offset += wire.overhead + h.length;
        }
        try std.testing.expect(pushes <= 1);
        if (pushes == 0) self.control_packets += 1;
    }

    fn findGroup(self: *@This(), id: u32) !*Group {
        for (self.groups[0..self.group_count]) |*item| if (item.id == id) return item;
        try std.testing.expect(self.group_count < self.groups.len);
        const item = &self.groups[self.group_count];
        item.* = .{ .id = id };
        self.group_count += 1;
        return item;
    }

    pub fn reset(self: *@This()) void {
        self.data = 0;
        self.parity = 0;
        self.tracking = false;
        self.group_count = 0;
        self.push_mask = 0;
        self.duplicate_pushes = 0;
        self.duplicate_parity = 0;
        self.control_packets = 0;
    }

    pub fn beginRecovery(self: *@This(), sequence: u32, mss: usize) void {
        self.reset();
        self.tracking = true;
        self.first_sequence = sequence;
        self.mss = mss;
    }

    pub fn proveDelivery(self: *@This(), prefix: u32, active_group: u32, open: bool) void {
        if (!open) return;
        for (self.groups[0..self.group_count]) |*item| {
            if (item.id == active_group and !item.control and item.end != null and wire.diff(prefix, item.end.?) >= 0)
                item.delivered = true;
        }
    }

    pub fn verifyRecovery(self: *@This(), minimum_groups: usize, require_full: bool, next_group: u32) !void {
        try std.testing.expectEqual(@as(u16, 0x3ff), self.push_mask);
        try std.testing.expect(self.group_count >= minimum_groups);
        try std.testing.expectEqual(10 + self.duplicate_pushes + self.control_packets, self.data);
        var full = false;
        var unique_parity: usize = 0;
        for (self.groups[0..self.group_count]) |item| {
            try std.testing.expect(wire.diff(next_group, item.id) > 0);
            const real: u8 = if (item.parity_mask == 0) @intCast(@popCount(item.data_mask)) else item.real_data;
            try std.testing.expect(real > 0);
            try std.testing.expectEqual(@as(u16, (@as(u16, 1) << @as(u4, @intCast(real))) - 1), item.data_mask);
            if (item.parity_mask != 7) {
                try std.testing.expect(item.delivered);
                try std.testing.expect(item.parity_mask == 0 or item.parity_mask == 1);
            }
            unique_parity += @popCount(item.parity_mask);
            full = full or real == 10 and item.parity_mask == 7;
            std.debug.print("FEC group={d} data={d} parity_mask={x} delivered_before_seal={}\n", .{ item.id, real, item.parity_mask, item.delivered });
        }
        try std.testing.expectEqual(unique_parity + self.duplicate_parity, self.parity);
        if (require_full) try std.testing.expect(full);
        std.debug.print("FEC recovery: groups={d} data={d} parity={d} duplicate_pushes={d}\n", .{
            self.group_count, self.data, self.parity, self.duplicate_pushes,
        });
    }
};
