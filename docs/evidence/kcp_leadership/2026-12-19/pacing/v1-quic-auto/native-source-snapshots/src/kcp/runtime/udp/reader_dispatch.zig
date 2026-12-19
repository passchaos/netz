//! Retain interested OOB packets while dispatching later reliable/control traffic.
const std = @import("std");
const Impl = @import("../owner.zig").Impl;
const Peer = @import("../peer.zig").Peer;
const Stage = @import("receive.zig").Stage;
const Pool = @import("reader_pool.zig").Pool;
const types = @import("../types.zig");
const crypto = @import("../../crypto/mod.zig");
pub const Dispatch = *const fn (*Impl, std.Io.net.IncomingMessage) anyerror!?types.Event;

fn peer(self: *Impl, stage: *Stage, slot: usize) ?*Peer {
    const packet = stage.message(slot).*;
    const data = packet.data;
    if (packet.flags.trunc or data.len < crypto.wire.compact_overhead) return null;
    if ((data[0] & 0xb0) == 0x20) {
        if ((data[0] & 0x0f) != @intFromEnum(crypto.wire.Kind.oob)) return null;
    } else if (data[0] != 'N' or data[1] != 'K' or data[2] != 1 or data[3] != @intFromEnum(crypto.wire.Kind.oob)) return null;
    const header = crypto.wire.Header.decode(data) catch return null;
    const p = self.peers.get(header.connection_id) orelse return null;
    if (p.status != .active or p.datagrams == null or !packet.from.eql(&p.address) or packet.data.len > p.local.mtu) return null;
    if (p.local_source) |expected| {
        const actual = stage.localSource(slot) orelse return null;
        if (!expected.eql(actual)) return null;
    }
    return p;
}
fn blocked(self: *Impl, stage: *Stage, slot: usize) bool {
    const p = peer(self, stage, slot) orelse return false;
    const mask = Pool.bit(slot);
    if (stage.pool.instances[slot] != 0 and stage.pool.instances[slot] != p.instance) {
        stage.pool.forget(slot);
        return false;
    }
    const q = &p.datagrams.?;
    const length = stage.message(slot).data.len - crypto.wire.overheadOf(stage.message(slot).data).?;
    if (length > q.max_bytes) return false;
    if (q.readerState().seen) stage.pool.mark(slot, p.instance);
    return stage.pool.interested & mask != 0 and (q.len == q.slots.len or length > q.max_bytes - q.bytes);
}
pub fn prepare(self: *Impl, stage: *Stage) void {
    stage.pool.can_dispatch = false;
    for (stage.pool.order[0..stage.pool.count]) |slot| if (!blocked(self, stage, slot)) {
        stage.pool.can_dispatch = true;
        return;
    };
}
fn markBatch(self: *Impl, stage: *Stage, id: u64, instance: u64) void {
    for (stage.pool.order[0..stage.pool.count]) |slot| {
        if (!stage.pool.has(slot)) continue;
        const p = peer(self, stage, slot) orelse continue;
        if (p.timer.id != id or p.instance != instance) continue;
        if (stage.pool.instances[slot] != 0 and stage.pool.instances[slot] != instance) continue;
        stage.pool.mark(slot, instance);
    }
}
fn compact(self: *Impl, stage: *Stage) void {
    stage.pool.compact();
    // One spare slot always remains for subsequent traffic. Only interested,
    // blocked OOB packets can fill the pool without any dispatch progress.
    while (stage.pool.count >= stage.capacity) {
        const slot = stage.pool.dropNewestInterested();
        self.stats.received_datagrams += 1;
        self.stats.received_bytes += stage.message(slot).data.len;
        self.stats.dropped_staged_datagrams += 1;
    }
    // Once new traffic arrives, inactive cached messages must not reduce the
    // next socket read to one packet. Keep the oldest cached messages first.
    if (stage.pool.new_count > 0) {
        while (stage.capacity - stage.pool.count < stage.pool.read_limit) {
            var index = stage.pool.count;
            var dropped = false;
            while (index > 0) {
                index -= 1;
                const slot = stage.pool.order[index];
                if (stage.pool.interested & Pool.bit(slot) == 0) continue;
                const p = peer(self, stage, slot);
                if (p != null and p.?.datagrams.?.readerState().waiters > 0) continue;
                stage.pool.consume(slot);
                stage.pool.compact();
                self.stats.received_datagrams += 1;
                self.stats.received_bytes += stage.message(slot).data.len;
                self.stats.dropped_staged_datagrams += 1;
                dropped = true;
                break;
            }
            if (!dropped) break;
        }
    }
}
pub fn process(self: *Impl, stage: *Stage, wanted: ?u64, failure: ?anyerror, should_yield: *bool, dispatch: Dispatch) anyerror!?types.Event {
    defer compact(self, stage);
    const now = self.operation_now_ms;
    var event: ?types.Event = null;
    const force = if (failure != null) stage.pool.new_mask else 0;
    for (stage.pool.order[0..stage.pool.count]) |slot| {
        if (force & Pool.bit(slot) == 0 and blocked(self, stage, slot)) {
            should_yield.* = true;
            continue;
        }
        const interested = stage.pool.interested & Pool.bit(slot) != 0;
        stage.pool.consume(slot);
        self.operation_now_ms = now;
        self.operation_source = stage.localSource(slot);
        const received = try dispatch(self, stage.message(slot).*);
        event = event orelse received;
        if (failure != null) continue;
        if (received) |value| switch (value) {
            .datagram => |id| {
                const p = self.peers.get(id).?;
                if (interested or p.datagrams.?.readerState().seen) {
                    markBatch(self, stage, id, p.instance);
                    if (wanted == null or wanted.? != id) should_yield.* = true;
                    break;
                }
                if (wanted != null and wanted.? == id) break;
            },
            else => {},
        };
    }
    return event;
}
