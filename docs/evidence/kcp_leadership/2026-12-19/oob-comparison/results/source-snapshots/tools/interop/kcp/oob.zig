//! Unreliable out-of-band (OOB) burst protocol shared by native and Go peers.
const std = @import("std");

pub const magic: u32 = 0x4f4f4231; // "OOB1"
pub const quiet_window_ms: u64 = 20;
pub const done_marker: u8 = 0x7d;
pub const ack_marker: u8 = 0x7f;
pub const max_count: usize = 2048;
pub const max_payload: usize = 1247;
const receipt_header: usize = 24;

pub fn nowNs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}

pub fn bitmapBytes(count: usize) usize {
    return (count + 7) / 8;
}

pub fn fillPayload(bytes: []u8, index: usize) void {
    std.debug.assert(bytes.len >= 8);
    std.mem.writeInt(u64, bytes[0..8], index, .little);
    for (bytes[8..], 8..) |*byte, offset| byte.* = @truncate(offset * 17 + 3);
}

pub fn payloadMatches(bytes: []const u8, index: usize) bool {
    if (bytes.len < 8 or std.mem.readInt(u64, bytes[0..8], .little) != @as(u64, @intCast(index))) return false;
    for (bytes[8..], 8..) |byte, offset| if (byte != @as(u8, @truncate(offset * 17 + 3))) return false;
    return true;
}

pub fn payloadChecksum(index: usize, payload_size: usize) u64 {
    var sum: u64 = 0;
    var value = index;
    for (0..@min(payload_size, 8)) |_| {
        sum += value & 0xff;
        value >>= 8;
    }
    for (8..payload_size) |offset| sum += @as(u8, @truncate(offset * 17 + 3));
    return sum;
}

pub fn totalChecksum(count: usize, payload_size: usize) u64 {
    var sum: u64 = 0;
    for (0..count) |index| sum += payloadChecksum(index, payload_size);
    return sum;
}

pub fn getBit(bitmap: []const u8, index: usize) bool {
    return bitmap[index / 8] & (@as(u8, 1) << @intCast(index % 8)) != 0;
}

pub fn setBit(bitmap: []u8, index: usize) bool {
    const mask = @as(u8, 1) << @intCast(index % 8);
    const slot = &bitmap[index / 8];
    if (slot.* & mask != 0) return false;
    slot.* |= mask;
    return true;
}

pub fn popcount(bitmap: []const u8) usize {
    var total: usize = 0;
    for (bitmap) |byte| total += @popCount(byte);
    return total;
}

pub fn deliveredChecksum(bitmap: []const u8, count: usize, payload_size: usize) u64 {
    var sum: u64 = 0;
    for (0..count) |index| if (getBit(bitmap, index)) {
        sum += payloadChecksum(index, payload_size);
    };
    return sum;
}

pub const Snapshot = struct {
    delivered: usize,
    duplicates: usize,
    checksum: u64,
};

pub fn encodeReceipt(out: []u8, count: usize, snapshot: Snapshot, bitmap: []const u8) ![]const u8 {
    const needed = receipt_header + bitmap.len;
    if (out.len < needed) return error.BufferTooSmall;
    std.mem.writeInt(u32, out[0..4], magic, .little);
    std.mem.writeInt(u32, out[4..8], @intCast(count), .little);
    std.mem.writeInt(u32, out[8..12], @intCast(snapshot.delivered), .little);
    std.mem.writeInt(u32, out[12..16], @intCast(snapshot.duplicates), .little);
    std.mem.writeInt(u64, out[16..24], snapshot.checksum, .little);
    @memcpy(out[receipt_header..needed], bitmap);
    return out[0..needed];
}

pub fn decodeReceipt(bytes: []const u8, count: usize) !Snapshot {
    if (count == 0 or count > max_count) return error.InvalidReceiptCount;
    const bitmap_len = bitmapBytes(count);
    if (bytes.len != receipt_header + bitmap_len) return error.InvalidReceiptLength;
    if (std.mem.readInt(u32, bytes[0..4], .little) != magic) return error.InvalidReceiptMagic;
    if (std.mem.readInt(u32, bytes[4..8], .little) != @as(u32, @intCast(count))) return error.InvalidReceiptCount;
    const delivered: usize = @intCast(std.mem.readInt(u32, bytes[8..12], .little));
    const duplicates: usize = @intCast(std.mem.readInt(u32, bytes[12..16], .little));
    if (delivered > count) return error.InvalidReceiptDelivered;
    const bitmap = bytes[receipt_header..];
    if (popcount(bitmap) != delivered) return error.InvalidReceiptBitmap;
    if (count % 8 != 0) {
        const used_mask: u8 = (@as(u8, 1) << @intCast(count % 8)) - 1;
        if (bitmap[bitmap.len - 1] & ~used_mask != 0) return error.InvalidReceiptBitmap;
    }
    return .{ .delivered = delivered, .duplicates = duplicates, .checksum = std.mem.readInt(u64, bytes[16..24], .little) };
}

/// Bounded collector for an unreliable OOB burst. The mutex guards only the
/// small delivery bitmap so a concurrent reliable reader can overlap it.
pub const Collector = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    count: usize,
    payload_size: usize,
    bitmap: []u8,
    mutex: std.Io.Mutex = .init,
    delivered: usize = 0,
    duplicates: usize = 0,
    checksum: u64 = 0,
    last_rx_ns: u64 = 0,
    failure: ?anyerror = null,
    complete: std.Io.Event = .unset,
    stop: std.atomic.Value(bool) = .init(false),

    pub fn init(allocator: std.mem.Allocator, io: std.Io, count: usize, payload_size: usize) !Collector {
        const bitmap = try allocator.alloc(u8, bitmapBytes(count));
        @memset(bitmap, 0);
        return .{ .allocator = allocator, .io = io, .count = count, .payload_size = payload_size, .bitmap = bitmap };
    }

    pub fn deinit(self: *Collector) void {
        self.allocator.free(self.bitmap);
        self.* = undefined;
    }

    fn lock(self: *Collector) void {
        self.mutex.lockUncancelable(self.io);
    }

    fn unlock(self: *Collector) void {
        self.mutex.unlock(self.io);
    }

    pub fn accept(self: *Collector, bytes: []const u8) !void {
        if (bytes.len != self.payload_size) return error.DatagramLengthMismatch;
        if (bytes.len < 8) return error.InvalidDatagramLength;
        const index: usize = @intCast(std.mem.readInt(u64, bytes[0..8], .little));
        if (index >= self.count) return error.InvalidDatagramIndex;
        if (!payloadMatches(bytes, index)) return error.DatagramPayloadMismatch;
        self.lock();
        defer self.unlock();
        self.last_rx_ns = nowNs(self.io);
        if (setBit(self.bitmap, index)) {
            self.delivered += 1;
            self.checksum += payloadChecksum(index, self.payload_size);
            if (self.delivered == self.count) self.complete.set(self.io);
        } else self.duplicates += 1;
    }

    pub fn fail(self: *Collector, err: anyerror) void {
        self.lock();
        defer self.unlock();
        if (self.failure == null) self.failure = err;
        self.complete.set(self.io);
    }

    pub fn waitDrain(self: *Collector, done_ns: u64) !void {
        const quiet_ns = quiet_window_ms * std.time.ns_per_ms;
        while (true) {
            self.lock();
            const delivered = self.delivered;
            const last_rx_ns = self.last_rx_ns;
            const failure = self.failure;
            self.unlock();
            if (failure) |err| return err;
            if (delivered == self.count) return;
            const deadline_ns = @max(last_rx_ns, done_ns) + quiet_ns;
            if (nowNs(self.io) >= deadline_ns) return;
            const deadline: std.Io.Clock.Timestamp = .{
                .clock = .awake,
                .raw = .{ .nanoseconds = @intCast(deadline_ns) },
            };
            self.complete.waitTimeout(self.io, .{ .deadline = deadline }) catch |err| switch (err) {
                error.Timeout => continue,
                else => return err,
            };
        }
    }

    pub fn snapshot(self: *Collector, bitmap_out: []u8) !Snapshot {
        if (bitmap_out.len != self.bitmap.len) return error.BufferTooSmall;
        self.lock();
        defer self.unlock();
        if (self.failure) |err| return err;
        @memcpy(bitmap_out, self.bitmap);
        return .{ .delivered = self.delivered, .duplicates = self.duplicates, .checksum = self.checksum };
    }

    pub fn readerLoop(self: *Collector, transport: anytype) void {
        var buffer: [max_payload]u8 = undefined;
        while (!self.stop.load(.acquire)) {
            const count = transport.readOobWithTimeout(&buffer, .fromMilliseconds(2)) catch |err| switch (err) {
                error.Timeout => continue,
                else => {
                    if (self.stop.load(.acquire)) return;
                    self.fail(err);
                    return;
                },
            };
            self.accept(buffer[0..count]) catch |err| {
                self.fail(err);
                return;
            };
        }
    }
};
