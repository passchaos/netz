//! Validate deprecated PRIORITY frame structure while ignoring priority
//! semantics. RFC 9218 priority is handled separately.
const http2 = @import("../../mod.zig");

pub fn parseHeaders(_: anytype, frame: http2.Frame) http2.Error!http2.HeadersPayload {
    // SelfDependentPriority is a stream error; the request reader maps it to
    // RST_STREAM(PROTOCOL_ERROR) and keeps the connection alive.
    return http2.HeadersPayload.parseIgnoringPriority(frame);
}

pub fn validateFrame(_: anytype, frame: http2.Frame) http2.Error!void {
    // PriorityPayload.parse checks the frame type, stream id, exact payload
    // length and RFC 9113 5.3.1 self-dependency.
    _ = try http2.PriorityPayload.parse(frame);
}
