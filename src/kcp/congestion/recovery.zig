//! Timeout recovery covers the transmitted flight in serial sequence space.
const wire = @import("../wire.zig");

pub const Sample = struct {
    sequence: u32,
    milliseconds: u32,
};

pub const Flight = struct {
    end: u32 = 0,
    active: bool = false,

    /// Additional timeouts in the same flight keep its original threshold.
    pub fn begin(self: *align(1) Flight, una: u32, transmitted_end: u32) bool {
        if (self.outstanding(una)) return false;
        self.* = .{ .end = transmitted_end, .active = true };
        return true;
    }

    pub fn outstanding(self: Flight, una: u32) bool {
        return self.active and wire.diff(una, self.end) < 0;
    }

    /// The last ACK of the old flight can empty it but only delivery of a
    /// post-timeout segment can reopen the congestion window.
    pub fn waitingForProgress(self: Flight, una: u32) bool {
        return self.active and wire.diff(una, self.end) <= 0;
    }

    pub fn sampledBelow(self: Flight, sample: Sample, limit: u32) bool {
        return self.active and wire.diff(sample.sequence, self.end) >= 0 and sample.milliseconds <= limit;
    }
};
