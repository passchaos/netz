//! Coding, retirement and bounded scheduling of a sealed group's parity.
const Encoder = @import("../encoder.zig").Encoder;
const packet = @import("../packet.zig");
const policy = @import("../policy.zig");

fn sendFrame(self: *Encoder, length: usize) !void {
    self.output.send(self.output.context, self.frame[0 .. packet.header_size + length]) catch |err| {
        const state = policy.state(self.frame);
        state.link.clear();
        state.partial.reset();
        return err;
    };
}
pub fn emit(self: *Encoder, index: u8, real: u8, shard: []const u8) !void {
    (packet.Header{ .group = self.group, .index = index, .data = self.config.data_shards, .parity = self.config.parity_shards, .real_data = real }).encode(self.frame[0..packet.header_size]);
    @memcpy(self.frame[packet.header_size..][0..shard.len], shard);
    return sendFrame(self, shard.len);
}
/// Encode one parity row directly into the output frame, avoiding retained
/// parity-shard storage and a second copy.
pub fn emitRow(self: *Encoder, index: u8, real: u8, parity_row: usize) !void {
    (packet.Header{ .group = self.group, .index = index, .data = self.config.data_shards, .parity = self.config.parity_shards, .real_data = real }).encode(self.frame[0..packet.header_size]);
    const shard = self.frame[packet.header_size..][0..self.max_length];
    self.codec.encodeRow(self.shards, self.count, parity_row, shard);
    return sendFrame(self, shard.len);
}
fn enabled(self: *const Encoder, state: *align(1) const policy.State) bool {
    const skip_gap = state.policy.skip_parity_gap_ms != 0 and state.last_gap_ms >= state.policy.skip_parity_gap_ms;
    return self.count >= state.policy.min_parity_data_shards and !skip_gap;
}
pub fn hasRedundantParity(self: *const Encoder) bool {
    if (self.count == 0) return false;
    const state = policy.state(self.frame);
    if (self.parity_ready) return self.count < state.parity_limit and self.parity_cursor < state.parity_limit;
    return self.count < self.config.parity_shards and enabled(self, state);
}
/// Clean adaptive FEC groups can reduce parity below the configured ratio.
/// Query receiver feedback whenever adaptive parity is enabled so full groups
/// and multi-record partial groups share the same fresh qualification.
pub fn partialReduction(self: *const Encoder) bool {
    if (self.count == 0 or self.config.parity_shards <= 1) return false;
    const state = policy.state(self.frame);
    return state.partial.enabled and enabled(self, state);
}
fn atMostOneUnacknowledged(state: *align(1) const policy.State) bool {
    if (!state.acknowledged.known or state.acknowledged.end == null or state.acknowledged.prefix == null) return false;
    const missing = packet.diff(state.acknowledged.end.?, state.acknowledged.prefix.?);
    return missing >= 0 and missing <= 1;
}
pub fn partialEligible(self: *const Encoder, state: *align(1) const policy.State, now_ms: u32) bool {
    _ = self;
    if (!state.partial.qualified(now_ms)) return false;
    const prefix = state.acknowledged.prefix orelse return false;
    return state.feedback.partialReady(prefix, now_ms);
}
fn plannedLimit(self: *const Encoder, state: *align(1) const policy.State, adaptive: bool) u8 {
    if (adaptive and state.partial.enabled) {
        // Clean zero-gap groups are self-delimiting at the receiver: full
        // groups compact on all configured systematic shards, while partial
        // groups deliver systematic shards immediately and release bounded
        // storage through age expiry or group eviction. A single reported gap
        // still emits one retention-releasing parity for recovery.
        if (self.count == self.config.data_shards) return 0;
        if (state.partial.clean >= 32 and state.feedback.remote_gap == 0) return 0;
        return 1;
    }
    if (state.acknowledged.delivered()) return 1;
    return self.config.parity_shards;
}
fn prepare(self: *Encoder, state: *align(1) policy.State, limit: u8) !void {
    if (self.parity_ready) return;
    // Even an acknowledged group announces its real size with one parity.
    state.parity_limit = limit;
    const stride = self.storage.len / self.codec.data_shards;
    for (0..self.count) |i| {
        const s = &self.shards[i];
        const buffer = self.storage[i * stride ..][0..self.max_length];
        if (s.*.len < buffer.len) @memset(buffer[s.*.len..], 0);
        s.* = buffer;
    }
    self.parity_ready = true;
}
fn complete(self: *Encoder, state: *align(1) policy.State) void {
    self.group +%= 1;
    self.count = 0;
    self.max_length = 0;
    self.parity_ready = false;
    self.parity_cursor = 0;
    self.first_at = null;
    state.last_gap_ms = 0;
    state.acknowledged.reset();
    state.parity_limit = 0;
    state.tail_at = null;
    state.defer_at = null;
}
pub fn retireAcknowledged(self: *Encoder) void {
    const state = policy.state(self.frame);
    // Only a successfully emitted first parity permits deferred-tail retirement.
    // Failed-output retries have no tail deadline and keep their selected limit.
    if (state.tail_at != null and state.acknowledged.delivered()) complete(self, state);
}
fn finishLimit(self: *Encoder, state: *align(1) policy.State, adaptive: bool) !void {
    if (self.count == 0) return;
    // Once output resumes, a failure must retain ordinary retry semantics.
    state.tail_at = null;
    state.defer_at = null;
    const emit_parity = self.parity_ready or enabled(self, state);
    if (emit_parity) {
        if (!self.parity_ready) {
            const limit = plannedLimit(self, state, adaptive);
            if (limit > 0) try prepare(self, state, limit);
        }
        while (self.parity_cursor < state.parity_limit) {
            const row = self.parity_cursor;
            const index = self.config.data_shards + row;
            self.parity_cursor += 1;
            try emitRow(self, @intCast(index), @intCast(self.count), row);
        }
    }
    complete(self, state);
}
fn cleanDeferredPartial(self: *const Encoder, state: *align(1) const policy.State, now_ms: u32) bool {
    if (!state.partial.enabled or state.link.clean < 2 or state.partial.clean < 2 or state.feedback.remote_gap >= 2) return false;
    if (self.count == 0 or self.count >= self.config.data_shards) return false;
    const age = packet.diff(now_ms, state.partial.last_at);
    if (age < 0 or age > 1000) return false;
    return atMostOneUnacknowledged(state);
}
pub fn finish(self: *Encoder) !void {
    return finishLimit(self, policy.state(self.frame), false);
}
pub fn finishAdaptive(self: *Encoder, now_ms: u32) !void {
    const state = policy.state(self.frame);
    return finishLimit(self, state, partialEligible(self, state, now_ms) or cleanDeferredPartial(self, state, now_ms));
}
pub fn updateSpaced(self: *Encoder, now_ms: u32, delay_ms: u32) !void {
    if (self.count == 0) return;
    const state = policy.state(self.frame);
    if (state.tail_at) |at| {
        if (packet.diff(now_ms, at) >= 0) try finish(self);
        return;
    }
    if (self.parity_ready or self.count == self.config.data_shards) return finish(self);
    if (packet.diff(now_ms, self.first_at.? +% self.config.max_group_age_ms) < 0) return;
    const adaptive = partialEligible(self, state, now_ms);
    const limit = plannedLimit(self, state, adaptive);
    if (delay_ms == 0 or !enabled(self, state) or limit <= self.count or
        !state.acknowledged.known or state.acknowledged.prefix == null or
        state.acknowledged.end == null or state.acknowledged.delivered()) return finishLimit(self, state, adaptive);
    try prepare(self, state, limit);
    // The first wave can recover all actual data shards. Only redundancy
    // beyond that requirement waits for a later ACK or the tail deadline.
    while (self.parity_cursor < self.count) {
        const row = self.parity_cursor;
        const index = self.config.data_shards + row;
        self.parity_cursor += 1;
        try emitRow(self, @intCast(index), @intCast(self.count), row);
    }
    if (self.parity_cursor >= state.parity_limit) {
        complete(self, state);
        return;
    }
    // Reuse the current group's coding storage; a new PUSH finishes this tail
    // before reusing its columns, so systematic output never waits for a timer.
    state.tail_at = now_ms +% @min(delay_ms, 60000);
}
test {
    _ = @import("spacing_test.zig");
    _ = @import("adaptive_test.zig");
    _ = @import("partial.zig");
}
