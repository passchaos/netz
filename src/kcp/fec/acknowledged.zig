//! Cumulative ARQ proof for omitting redundancy after whole-record delivery.
const wire = @import("../wire.zig");
pub const State = struct {
    prefix: ?u32 = null,
    end: ?u32 = null,
    known: bool = true,

    pub fn acknowledge(self: *align(1) State, prefix: u32) void {
        if (self.prefix == null or wire.diff(prefix, self.prefix.?) >= 0) self.prefix = prefix;
    }
    pub fn observe(self: *align(1) State, bytes: []const u8) void {
        if (self.prefix == null) self.known = false;
        if (!self.known) return;
        if (bytes.len == 0) {
            self.known = false;
            return;
        }
        var offset: usize = 0;
        while (offset < bytes.len) {
            const h = wire.Header.decode(bytes[offset..]) catch {
                self.known = false;
                return;
            };
            if (h.command != .push or h.length > bytes.len - offset - wire.overhead) {
                self.known = false;
                return;
            }
            const end = h.sequence +% 1;
            if (self.end == null or wire.diff(end, self.end.?) > 0) self.end = end;
            offset += wire.overhead + h.length;
        }
    }
    pub fn delivered(self: *align(1) const State) bool {
        return self.known and self.end != null and self.prefix != null and wire.diff(self.prefix.?, self.end.?) >= 0;
    }
    pub fn reset(self: *align(1) State) void {
        self.end = null;
        self.known = true;
    }
};
test {
    _ = @import("acknowledged_test.zig");
}
