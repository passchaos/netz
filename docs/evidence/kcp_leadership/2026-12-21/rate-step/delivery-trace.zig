const std = @import("std");
const Sample = struct { ms: u32, window: u32, rtt_ns: u64, payload_rate: u64, wire_rate: u64 };
var samples: [8192]Sample = undefined;
var count: usize = 0;
var overflow: usize = 0;

pub fn add(ms: u32, window: u32, rtt_ns: u64, payload_rate: u64, wire_rate: u64) void {
    if (count == samples.len) {
        overflow += 1;
        return;
    }
    samples[count] = .{ .ms = ms, .window = window, .rtt_ns = rtt_ns, .payload_rate = payload_rate, .wire_rate = wire_rate };
    count += 1;
}

pub fn dump() void {
    std.debug.print("DELIVERY count={d} overflow={d}\n", .{ count, overflow });
    for (samples[0..count]) |sample| {
        std.debug.print("DELIVERY {d} {d} {d} {d} {d}\n", .{ sample.ms, sample.window, sample.rtt_ns, sample.payload_rate, sample.wire_rate });
    }
}
