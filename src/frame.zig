//! Iris wire format, version 1. All integers are big-endian.
//!
//! After the transport is established (and, for TCP, after the TLS 1.3
//! handshake), each side sends a 12-byte preface without waiting for the
//! other:
//!
//!     0  4  magic "IRIS"
//!     4  1  lowest protocol version supported
//!     5  1  highest protocol version supported
//!     6  2  flags, zero in version 1; receivers ignore unknown bits
//!     8  4  largest DATA payload this side accepts (1 ..= max_payload)
//!
//! Both sides then use min(max_a, max_b), which must be at least
//! max(min_a, min_b). Every later byte belongs to a frame:
//!
//!     0  1  type
//!     1  3  payload length
//!     4  n  payload
//!
//! See docs/protocol.md for frame semantics.

const std = @import("std");

pub const magic = "IRIS".*;
pub const version: u8 = 1;
pub const preface_len = 12;
pub const header_len = 4;
/// Largest payload a 24-bit length can describe.
pub const max_payload: u32 = (1 << 24) - 1;

pub const Type = enum(u8) {
    /// Application message; payload is opaque.
    data = 0x00,
    /// Liveness probe; 8 opaque bytes that the peer echoes in a pong.
    ping = 0x01,
    pong = 0x02,
    /// Cumulative count of DATA frames the sender's application has consumed.
    ack = 0x03,
    /// The sender will send no further frames; payload is a CloseCode.
    close = 0x04,
    _,

    /// Types 0x80 and above are extensions a receiver may skip.
    pub fn isExtension(t: Type) bool {
        return @backingInt(t) >= 0x80;
    }
};

pub const CloseCode = enum(u16) {
    normal = 0,
    going_away = 1,
    /// The connection reached its encryption limit and must be re-established.
    rekey = 2,
    protocol_error = 3,
    message_too_large = 4,
    timeout = 5,
    _,
};

pub const ping_len = 8;
pub const ack_len = 8;
pub const close_len = 2;

pub const Header = struct {
    type: Type,
    len: u32,
};

pub const Error = error{
    /// A type below 0x80 that this version does not define.
    UnknownFrameType,
    /// DATA longer than the negotiated limit.
    FrameTooLarge,
    /// A control frame whose payload length is not the one its type requires.
    InvalidControlFrame,
};

/// Decodes and validates a header. Returns null when fewer than
/// `header_len` bytes are available.
pub fn parseHeader(bytes: []const u8, max_data: u32) Error!?Header {
    if (bytes.len < header_len) return null;
    const t: Type = @fromBackingInt(@intCast(bytes[0]));
    const len = std.mem.readInt(u24, bytes[1..4], .big);
    switch (t) {
        .data => if (len > max_data) return error.FrameTooLarge,
        .ping, .pong => if (len != ping_len) return error.InvalidControlFrame,
        .ack => if (len != ack_len) return error.InvalidControlFrame,
        .close => if (len != close_len) return error.InvalidControlFrame,
        _ => if (!t.isExtension()) return error.UnknownFrameType,
    }
    return .{ .type = t, .len = len };
}

pub fn writeHeader(out: *[header_len]u8, t: Type, len: u32) void {
    std.debug.assert(len <= max_payload);
    out[0] = @backingInt(t);
    std.mem.writeInt(u24, out[1..4], @intCast(len), .big);
}

pub const Preface = struct {
    min_version: u8 = version,
    max_version: u8 = version,
    max_message: u32,

    pub fn encode(p: Preface) [preface_len]u8 {
        std.debug.assert(p.max_message >= 1 and p.max_message <= max_payload);
        var out: [preface_len]u8 = undefined;
        out[0..4].* = magic;
        out[4] = p.min_version;
        out[5] = p.max_version;
        std.mem.writeInt(u16, out[6..8], 0, .big);
        std.mem.writeInt(u32, out[8..12], p.max_message, .big);
        return out;
    }

    pub const DecodeError = error{ BadMagic, InvalidPreface };

    pub fn decode(bytes: *const [preface_len]u8) DecodeError!Preface {
        if (!std.mem.eql(u8, bytes[0..4], &magic)) return error.BadMagic;
        const p: Preface = .{
            .min_version = bytes[4],
            .max_version = bytes[5],
            .max_message = std.mem.readInt(u32, bytes[8..12], .big),
        };
        if (p.min_version == 0 or p.min_version > p.max_version) return error.InvalidPreface;
        if (p.max_message == 0) return error.InvalidPreface;
        return p;
    }

    /// The version both sides speak, or null when the ranges do not overlap.
    pub fn negotiate(local: Preface, remote: Preface) ?u8 {
        const v = @min(local.max_version, remote.max_version);
        if (v < @max(local.min_version, remote.min_version)) return null;
        return v;
    }
};

test "header round trip and validation" {
    var h: [header_len]u8 = undefined;
    writeHeader(&h, .data, 300);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 1, 44 }, &h);
    try std.testing.expectEqual(Header{ .type = .data, .len = 300 }, (try parseHeader(&h, 300)).?);
    try std.testing.expectError(error.FrameTooLarge, parseHeader(&h, 299));
    try std.testing.expectEqual(null, try parseHeader(h[0..3], 300));

    writeHeader(&h, .ping, 7);
    try std.testing.expectError(error.InvalidControlFrame, parseHeader(&h, 1 << 20));
    writeHeader(&h, .close, close_len);
    _ = (try parseHeader(&h, 0)).?;

    h = .{ 0x05, 0, 0, 0 };
    try std.testing.expectError(error.UnknownFrameType, parseHeader(&h, 1));
    h = .{ 0x80, 0xff, 0xff, 0xff };
    try std.testing.expectEqual(Header{ .type = @fromBackingInt(@intCast(0x80)), .len = max_payload }, (try parseHeader(&h, 0)).?);
}

test "preface negotiation" {
    const a: Preface = .{ .max_message = 1024 };
    const bytes = a.encode();
    try std.testing.expectEqualSlices(u8, "IRIS\x01\x01\x00\x00\x00\x00\x04\x00", &bytes);
    try std.testing.expectEqual(a, try Preface.decode(&bytes));
    try std.testing.expectEqual(@as(?u8, 1), a.negotiate(.{ .min_version = 1, .max_version = 4, .max_message = 1 }));
    try std.testing.expectEqual(@as(?u8, null), a.negotiate(.{ .min_version = 2, .max_version = 4, .max_message = 1 }));

    var bad = bytes;
    bad[0] = 'X';
    try std.testing.expectError(error.BadMagic, Preface.decode(&bad));
    bad = bytes;
    bad[4] = 2;
    try std.testing.expectError(error.InvalidPreface, Preface.decode(&bad));
    bad = bytes;
    @memset(bad[8..12], 0);
    try std.testing.expectError(error.InvalidPreface, Preface.decode(&bad));
}

/// Splits arbitrary input into frames the way a connection does, checking
/// that the parser never reads past its input or accepts an invalid length.
fn fuzzFrames(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const input = buf[0..smith.slice(&buf)];
    const limit: u32 = 64;
    var rest: []const u8 = input;
    while (true) {
        const h = (parseHeader(rest, limit) catch return) orelse return;
        switch (h.type) {
            .data => try std.testing.expect(h.len <= limit),
            .ping, .pong, .ack => try std.testing.expectEqual(@as(u32, 8), h.len),
            .close => try std.testing.expectEqual(@as(u32, 2), h.len),
            _ => try std.testing.expect(h.type.isExtension()),
        }
        if (rest.len - header_len < h.len) return;
        rest = rest[header_len + h.len ..];
    }
}

test "fuzz frame parser" {
    try std.testing.fuzz({}, fuzzFrames, .{ .corpus = &.{
        "\x00\x00\x00\x03abc\x01\x00\x00\x08pingping",
        "\x80\x00\x00\x01x\x04\x00\x00\x02\x00\x00",
    } });
}

fn fuzzPreface(_: void, smith: *std.testing.Smith) !void {
    var bytes: [preface_len]u8 = undefined;
    smith.bytes(&bytes);
    const p = Preface.decode(&bytes) catch return;
    try std.testing.expect(p.min_version >= 1 and p.min_version <= p.max_version and p.max_message >= 1);
    if ((Preface{ .max_message = 1 }).negotiate(p)) |v| try std.testing.expectEqual(@as(u8, 1), v);
}

test "fuzz preface" {
    try std.testing.fuzz({}, fuzzPreface, .{});
}
