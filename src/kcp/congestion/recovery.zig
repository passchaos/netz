//! Timeout recovery covers the transmitted flight in serial sequence space.
const wire = @import("../wire.zig");
const std = @import("std");

pub const Sample = struct {
    sequence: u32,
    milliseconds: u32,
};

pub const TimeoutProbe = struct {
    sequence: u32,
    first_sent_at: u32,
};

pub const Flight = struct {
    end: u32 = 0,
    first_sent_at: u32 = 0,
    probe_distance: u16 = 0,
    active: bool = false,
    original_acked: bool = false,

    /// Additional timeouts in the same flight keep its original threshold.
    pub fn begin(self: *align(1) Flight, una: u32, transmitted_end: u32, probe: ?TimeoutProbe) bool {
        if (self.outstanding(una)) return false;
        self.* = .{ .end = transmitted_end, .active = true };
        if (probe) |sent| {
            const distance = transmitted_end -% sent.sequence;
            // A nonzero distance fits the configured segment window and
            // identifies a remembered send even when its clock is zero.
            if (distance > 0 and distance <= std.math.maxInt(u16)) {
                self.probe_distance = @intCast(distance);
                self.first_sent_at = sent.first_sent_at;
            }
        }
        return true;
    }

    pub fn outstanding(self: *align(1) const Flight, una: u32) bool {
        return self.active and wire.diff(una, self.end) < 0;
    }

    pub fn acknowledgeOriginal(self: *align(1) Flight, sequence: u32, timestamp: u32) void {
        if (self.active and self.probe_distance != 0 and self.end -% self.probe_distance == sequence and
            self.first_sent_at == timestamp) self.original_acked = true;
    }

    /// The last ACK of the old flight can empty it but only delivery of a
    /// post-timeout segment can reopen the congestion window.
    pub fn waitingForProgress(self: *align(1) const Flight, una: u32) bool {
        return self.active and wire.diff(una, self.end) <= 0;
    }

    pub fn sampledBelow(self: *align(1) const Flight, sample: Sample, limit: u32) bool {
        return self.active and wire.diff(sample.sequence, self.end) >= 0 and sample.milliseconds <= limit;
    }
};
