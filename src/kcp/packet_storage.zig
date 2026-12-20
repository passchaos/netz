//! Metadata retained behind the owned KCP packet buffer.
const std = @import("std");
const adaptive = @import("congestion/adaptive.zig");

pub const Capabilities = packed struct {
    compact_ack_offered: bool = false,
    compact_ack_tx: bool = false,
};

pub const trailer_size = adaptive.storage_size + @sizeOf(Capabilities);

pub fn trailer(buffer: []u8) []u8 {
    return buffer.ptr[buffer.len..][0..trailer_size];
}

pub fn capabilities(buffer: []u8) *align(1) Capabilities {
    return std.mem.bytesAsValue(Capabilities, trailer(buffer)[adaptive.storage_size..][0..@sizeOf(Capabilities)]);
}
