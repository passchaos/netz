//! Systematic Reed-Solomon erasure coding. Packet framing and group lifecycle
//! belong to the UDP transport; the codec operates on caller-owned shards.
pub const Encoder = @import("encoder.zig").Encoder;
pub const Decoder = @import("decoder.zig").Decoder;
pub const packet = @import("packet.zig");
pub const Codec = @import("codec.zig").Codec;
pub const ParityPolicy = @import("policy.zig").ParityPolicy;
test {
    _ = @import("codec_test.zig");
    _ = @import("vector.zig");
    _ = @import("prepared_test.zig");
    _ = @import("packet_test.zig");
    _ = @import("pipeline_test.zig");
    _ = @import("alloc_test.zig");
    _ = @import("zeroing_test.zig");
    _ = @import("policy_test.zig");
    _ = @import("recovery/mod.zig");
}
