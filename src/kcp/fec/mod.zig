//! Systematic Reed-Solomon erasure coding. Packet framing and group lifecycle
//! belong to the UDP transport; the codec operates on caller-owned shards.
pub const Codec = @import("codec.zig").Codec;
test {
    _ = @import("codec_test.zig");
}
